package dev.adminmcp.audit

import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.beans.factory.annotation.Value
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.jdbc.core.simple.JdbcClient
import tools.jackson.databind.ObjectMapper
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.util.UUID
import java.util.concurrent.Executors
import kotlin.test.assertEquals
import kotlin.test.assertTrue

@SpringBootTest(
    webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = [
        "audit.token=test-token-0123456789",
        "spring.datasource.url=jdbc:h2:mem:audit-test;DB_CLOSE_DELAY=-1",
    ],
)
class AuditApiTest {
    @Value("\${local.server.port}") var port: Int = 0
    @Autowired lateinit var mapper: ObjectMapper
    @Autowired lateinit var jdbc: JdbcClient

    @BeforeEach
    fun clean() {
        jdbc.sql("DELETE FROM audit_events").update()
    }

    private val http = HttpClient.newHttpClient()
    private val token = "test-token-0123456789"

    private fun call(method: String, path: String, body: Any? = null, auth: String? = token): HttpResponse<String> {
        val req = HttpRequest.newBuilder(URI("http://localhost:$port$path"))
            .method(method, body?.let { HttpRequest.BodyPublishers.ofString(mapper.writeValueAsString(it)) } ?: HttpRequest.BodyPublishers.noBody())
            .header("content-type", "application/json")
            .apply { auth?.let { header("authorization", "Bearer $it") } }
            .build()
        return http.send(req, HttpResponse.BodyHandlers.ofString())
    }

    private fun event(tool: String = "list_users", outcome: String = "success", id: String = UUID.randomUUID().toString()) = mapOf(
        "id" to id,
        "timestamp" to "2026-12-01T10:00:00.000Z",
        "actorId" to "ada-admin",
        "actorRole" to "admin",
        "tool" to tool,
        "permission" to "users:read",
        "decision" to if (outcome == "denied") "denied" else "allowed",
        "outcome" to outcome,
        "args" to mapOf("search" to "ada"),
        "durationMs" to 3,
    )

    private fun json(s: String): Map<*, *> = mapper.readValue(s, Map::class.java)
    private fun jsonList(s: String): List<Map<*, *>> = mapper.readValue(s, List::class.java).map { it as Map<*, *> }

    @Test
    fun `rejects requests without the bearer token`() {
        assertEquals(401, call("GET", "/api/audit/events", auth = null).statusCode())
        assertEquals(401, call("POST", "/api/audit/events", event(), auth = "wrong-token-xxxxxxxx").statusCode())
    }

    @Test
    fun `appends events into a verifiable chain`() {
        val first = json(call("POST", "/api/audit/events", event()).also { assertEquals(201, it.statusCode()) }.body())
        val second = json(call("POST", "/api/audit/events", event("suspend_user")).body())
        assertEquals(1, first["seq"])
        assertEquals(HashChain.GENESIS, first["prevHash"])
        assertEquals(first["hash"], second["prevHash"])
        assertEquals(mapOf("ok" to true, "count" to 2), json(call("GET", "/api/audit/verify").body()))
    }

    @Test
    fun `retrying the same event is idempotent, different content is a conflict`() {
        val e = event()
        assertEquals(201, call("POST", "/api/audit/events", e).statusCode())
        assertEquals(200, call("POST", "/api/audit/events", e).statusCode())
        assertEquals(409, call("POST", "/api/audit/events", e + ("tool" to "delete_user")).statusCode())
        assertEquals(1, json(call("GET", "/api/audit/verify").body())["count"])
    }

    @Test
    fun `validates events`() {
        assertEquals(400, call("POST", "/api/audit/events", event() + ("actorRole" to "root")).statusCode())
        assertEquals(400, call("POST", "/api/audit/events", event() - "durationMs").statusCode())
        assertEquals(400, call("POST", "/api/audit/events", event() + ("decision" to "denied")).statusCode())
    }

    @Test
    fun `filters newest first`() {
        repeat(3) { call("POST", "/api/audit/events", event()) }
        call("POST", "/api/audit/events", event("suspend_user", outcome = "denied"))
        val denied = jsonList(call("GET", "/api/audit/events?outcome=denied").body())
        assertEquals(listOf("suspend_user"), denied.map { it["tool"] })
        val all = jsonList(call("GET", "/api/audit/events?limit=2").body())
        assertEquals(listOf(4, 3), all.map { it["seq"] })
    }

    @Test
    fun `detects tampering in the database`() {
        repeat(3) { call("POST", "/api/audit/events", event()) }
        jdbc.sql("UPDATE audit_events SET event_json = REPLACE(event_json, 'ada-admin', 'someone') WHERE seq = 2").update()
        assertEquals(
            mapOf("ok" to false, "count" to 3, "brokenAt" to 2, "reason" to "content hash mismatch"),
            json(call("GET", "/api/audit/verify").body()),
        )
    }

    @Test
    fun `concurrent appends never fork the chain`() {
        val pool = Executors.newFixedThreadPool(8)
        (1..40).map { pool.submit<Int> { call("POST", "/api/audit/events", event()).statusCode() } }.forEach { assertEquals(201, it.get()) }
        pool.shutdown()
        val result = json(call("GET", "/api/audit/verify").body())
        assertTrue(result["ok"] == true, "chain should verify: $result")
        assertEquals(40, result["count"])
    }
}
