package dev.adminmcp.audit

import kotlin.test.Test
import kotlin.test.assertEquals

/** Test vector produced by the TypeScript server's canonicalJson/chainHash. Both sides must agree byte for byte. */
class CanonicalJsonTest {
    private val event = mapOf(
        "id" to "3f1c2a8e-1b2c-4d5e-8f90-123456789abc",
        "timestamp" to "2026-12-01T10:00:00.000Z",
        "actorId" to "grace-operator",
        "actorRole" to "operator",
        "tool" to "suspend_user",
        "permission" to "users:write",
        "decision" to "allowed",
        "outcome" to "success",
        "args" to mapOf(
            "userId" to "usr_0003",
            "reason" to "Ünïcode \"quoted\"\n\ttab \u0001 ✓",
            "nested" to mapOf("b" to listOf(1, true, null), "a" to 2.5),
        ),
        "durationMs" to 4,
    )

    @Test
    fun `matches the TypeScript canonical form`() {
        assertEquals(
            """{"actorId":"grace-operator","actorRole":"operator","args":{"nested":{"a":2.5,"b":[1,true,null]},"reason":"Ünïcode \"quoted\"\n\ttab \u0001 ✓","userId":"usr_0003"},"decision":"allowed","durationMs":4,"id":"3f1c2a8e-1b2c-4d5e-8f90-123456789abc","outcome":"success","permission":"users:write","timestamp":"2026-12-01T10:00:00.000Z","tool":"suspend_user"}""",
            CanonicalJson.write(event),
        )
    }

    @Test
    fun `matches the TypeScript chain hash`() {
        assertEquals(
            "473aa7b74e2ff49d4067c4c57ede77178d41ee9ad88fb4dfb33a75edd0c2d556",
            HashChain.hash(HashChain.GENESIS, 1, CanonicalJson.write(event)),
        )
    }
}
