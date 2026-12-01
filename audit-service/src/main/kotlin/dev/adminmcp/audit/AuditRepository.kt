package dev.adminmcp.audit

import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.stereotype.Repository

data class StoredEvent(val seq: Long, val eventId: String, val eventJson: String, val prevHash: String, val hash: String)

@Repository
class AuditRepository(private val jdbc: JdbcClient) {

    fun last(): StoredEvent? =
        jdbc.sql("SELECT seq, event_id, event_json, prev_hash, hash FROM audit_events ORDER BY seq DESC LIMIT 1")
            .query(::map).optional().orElse(null)

    fun findByEventId(eventId: String): StoredEvent? =
        jdbc.sql("SELECT seq, event_id, event_json, prev_hash, hash FROM audit_events WHERE event_id = :id")
            .param("id", eventId).query(::map).optional().orElse(null)

    fun insert(e: StoredEvent, event: Map<String, Any?>) {
        jdbc.sql(
            """
            INSERT INTO audit_events (seq, event_id, ts, actor_id, tool, outcome, event_json, prev_hash, hash)
            VALUES (:seq, :eventId, :ts, :actorId, :tool, :outcome, :eventJson, :prevHash, :hash)
            """.trimIndent(),
        )
            .param("seq", e.seq).param("eventId", e.eventId)
            .param("ts", event["timestamp"]).param("actorId", event["actorId"])
            .param("tool", event["tool"]).param("outcome", event["outcome"])
            .param("eventJson", e.eventJson).param("prevHash", e.prevHash).param("hash", e.hash)
            .update()
    }

    /** Newest first. The indexed columns are only used to filter; the hashed event_json is what gets returned. */
    fun query(q: AuditQuery): List<StoredEvent> {
        val where = mutableListOf<String>()
        val params = mutableMapOf<String, Any>("limit" to q.limit)
        q.actorId?.let { where += "actor_id = :actorId"; params["actorId"] = it }
        q.tool?.let { where += "tool = :tool"; params["tool"] = it }
        q.outcome?.let { where += "outcome = :outcome"; params["outcome"] = it }
        val sql = buildString {
            append("SELECT seq, event_id, event_json, prev_hash, hash FROM audit_events")
            if (where.isNotEmpty()) append(" WHERE ").append(where.joinToString(" AND "))
            append(" ORDER BY seq DESC LIMIT :limit")
        }
        return jdbc.sql(sql).params(params).query(::map).list()
    }

    fun forEachInOrder(action: (StoredEvent) -> Boolean) {
        jdbc.sql("SELECT seq, event_id, event_json, prev_hash, hash FROM audit_events ORDER BY seq ASC")
            .query(::map).stream().use { s -> s.iterator().let { while (it.hasNext()) if (!action(it.next())) break } }
    }

    fun count(): Long = jdbc.sql("SELECT COUNT(*) FROM audit_events").query(Long::class.java).single()

    private fun map(rs: java.sql.ResultSet, @Suppress("UNUSED_PARAMETER") n: Int) = StoredEvent(
        seq = rs.getLong("seq"),
        eventId = rs.getString("event_id"),
        eventJson = rs.getString("event_json"),
        prevHash = rs.getString("prev_hash"),
        hash = rs.getString("hash"),
    )
}
