package dev.adminmcp.audit

import com.fasterxml.jackson.annotation.JsonInclude

/** Incoming event, as sent by the MCP server. Fields are nullable so validation can report them. */
data class AuditEventRequest(
    val id: String? = null,
    val timestamp: String? = null,
    val actorId: String? = null,
    val actorRole: String? = null,
    val tool: String? = null,
    val permission: String? = null,
    val decision: String? = null,
    val outcome: String? = null,
    val args: Map<String, Any?>? = null,
    val error: String? = null,
    val durationMs: Long? = null,
)

@JsonInclude(JsonInclude.Include.NON_NULL)
data class VerifyResult(val ok: Boolean, val count: Long, val brokenAt: Long? = null, val reason: String? = null)

data class AuditQuery(val actorId: String?, val tool: String?, val outcome: String?, val limit: Int)

class ValidationException(message: String) : RuntimeException(message)
class ConflictException(message: String) : RuntimeException(message)

private val ROLES = setOf("viewer", "operator", "admin")
private val DECISIONS = setOf("allowed", "denied")
private val OUTCOMES = setOf("success", "error", "denied")
private val UUID_RE = Regex("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

/**
 * Validates the request and returns the event as an ordered map — exactly the
 * fields that get hashed. `error` is omitted when absent, matching the TS side
 * where an undefined property is dropped.
 */
fun AuditEventRequest.toCanonicalEvent(): Map<String, Any?> {
    fun req(name: String, v: String?): String = v?.takeIf { it.isNotBlank() } ?: throw ValidationException("$name is required")
    val id = req("id", id).also { if (!UUID_RE.matches(it)) throw ValidationException("id must be a UUID") }
    val ts = req("timestamp", timestamp).also {
        runCatching { java.time.Instant.parse(it) }.getOrElse { throw ValidationException("timestamp must be ISO-8601") }
    }
    val role = req("actorRole", actorRole).also { if (it !in ROLES) throw ValidationException("actorRole must be one of $ROLES") }
    val decision = req("decision", decision).also { if (it !in DECISIONS) throw ValidationException("decision must be one of $DECISIONS") }
    val outcome = req("outcome", outcome).also { if (it !in OUTCOMES) throw ValidationException("outcome must be one of $OUTCOMES") }
    if ((decision == "denied") != (outcome == "denied")) throw ValidationException("decision and outcome disagree")
    val duration = durationMs ?: throw ValidationException("durationMs is required")
    if (duration < 0) throw ValidationException("durationMs must be >= 0")

    return buildMap {
        put("id", id)
        put("timestamp", ts)
        put("actorId", req("actorId", actorId).take(200))
        put("actorRole", role)
        put("tool", req("tool", tool).take(100))
        put("permission", req("permission", permission).take(100))
        put("decision", decision)
        put("outcome", outcome)
        put("args", args ?: emptyMap<String, Any?>())
        if (error != null) put("error", error.take(2000))
        put("durationMs", duration)
    }
}
