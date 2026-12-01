package dev.adminmcp.audit

import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import tools.jackson.databind.ObjectMapper
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Owns the hash chain. Appends are serialized with a lock (one writer per
 * instance) and the seq primary key makes a forked chain impossible even if
 * two instances ever wrote to the same database: the second insert would fail.
 */
@Service
class AuditService(private val repo: AuditRepository, private val mapper: ObjectMapper) {
    private val appendLock = ReentrantLock()

    data class AppendResult(val record: Map<String, Any?>, val created: Boolean)

    @Transactional
    fun append(request: AuditEventRequest): AppendResult = appendLock.withLock {
        val event = request.toCanonicalEvent()
        val eventJson = CanonicalJson.write(event)

        // Idempotent retries: the same event id with the same content returns the original record.
        repo.findByEventId(event["id"] as String)?.let { existing ->
            if (existing.eventJson != eventJson) throw ConflictException("event ${event["id"]} already recorded with different content")
            return@withLock AppendResult(toRecord(existing), created = false)
        }

        val last = repo.last()
        val seq = (last?.seq ?: 0) + 1
        val prevHash = last?.hash ?: HashChain.GENESIS
        val stored = StoredEvent(seq, event["id"] as String, eventJson, prevHash, HashChain.hash(prevHash, seq, eventJson))
        repo.insert(stored, event)
        AppendResult(toRecord(stored), created = true)
    }

    fun query(q: AuditQuery): List<Map<String, Any?>> = repo.query(q).map(::toRecord)

    fun verify(): VerifyResult {
        var expectedSeq = 1L
        var prev = HashChain.GENESIS
        var failure: VerifyResult? = null
        repo.forEachInOrder { e ->
            failure = when {
                e.seq != expectedSeq -> VerifyResult(false, 0, e.seq, "expected seq $expectedSeq")
                e.prevHash != prev -> VerifyResult(false, 0, e.seq, "prevHash mismatch")
                HashChain.hash(prev, e.seq, e.eventJson) != e.hash -> VerifyResult(false, 0, e.seq, "content hash mismatch")
                else -> null
            }
            prev = e.hash
            expectedSeq++
            failure == null
        }
        val count = repo.count()
        return failure?.copy(count = count) ?: VerifyResult(ok = true, count = count)
    }

    @Suppress("UNCHECKED_CAST")
    private fun toRecord(e: StoredEvent): Map<String, Any?> {
        val event = mapper.readValue(e.eventJson, LinkedHashMap::class.java) as LinkedHashMap<String, Any?>
        event["seq"] = e.seq
        event["prevHash"] = e.prevHash
        event["hash"] = e.hash
        return event
    }
}
