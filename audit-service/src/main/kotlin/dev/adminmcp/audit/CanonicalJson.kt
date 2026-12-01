package dev.adminmcp.audit

import java.security.MessageDigest

/**
 * Canonical JSON: object keys sorted, null-valued keys kept, no whitespace,
 * strings escaped exactly like JavaScript's JSON.stringify.
 *
 * It must produce the same bytes as `canonicalJson` in the TypeScript server
 * (admin-mcp-server/src/audit.ts) so either side can verify the other's chain.
 */
object CanonicalJson {
    fun write(value: Any?): String = StringBuilder().also { append(it, value) }.toString()

    private fun append(sb: StringBuilder, value: Any?) {
        when (value) {
            null -> sb.append("null")
            is String -> appendString(sb, value)
            is Boolean -> sb.append(value)
            is Int, is Long, is Short, is Byte, is java.math.BigInteger -> sb.append(value.toString())
            is Number -> appendNumber(sb, value.toDouble())
            is Map<*, *> -> {
                sb.append('{')
                value.entries
                    .map { (k, v) -> k.toString() to v }
                    .sortedWith { a, b -> compareUtf16(a.first, b.first) }
                    .forEachIndexed { i, (k, v) ->
                        if (i > 0) sb.append(',')
                        appendString(sb, k)
                        sb.append(':')
                        append(sb, v)
                    }
                sb.append('}')
            }
            is Iterable<*> -> {
                sb.append('[')
                value.forEachIndexed { i, v -> if (i > 0) sb.append(','); append(sb, v) }
                sb.append(']')
            }
            else -> throw IllegalArgumentException("unsupported JSON value: ${value::class.simpleName}")
        }
    }

    /** JS sorts keys by UTF-16 code units, which is what String.compareTo does. */
    private fun compareUtf16(a: String, b: String) = a.compareTo(b)

    private fun appendNumber(sb: StringBuilder, d: Double) {
        require(d.isFinite()) { "non-finite numbers are not valid JSON" }
        // Whole numbers print without a fractional part, as in JS.
        if (d == Math.rint(d) && kotlin.math.abs(d) < 1e21) sb.append(d.toLong()) else sb.append(d.toString())
    }

    private fun appendString(sb: StringBuilder, s: String) {
        sb.append('"')
        var i = 0
        while (i < s.length) {
            val c = s[i]
            when {
                c == '"' -> sb.append("\\\"")
                c == '\\' -> sb.append("\\\\")
                c == '\b' -> sb.append("\\b")
                c == '\u000C' -> sb.append("\\f")
                c == '\n' -> sb.append("\\n")
                c == '\r' -> sb.append("\\r")
                c == '\t' -> sb.append("\\t")
                c < ' ' -> sb.append("\\u%04x".format(c.code))
                // Lone surrogates are escaped (well-formed JSON.stringify, ES2019).
                c.isHighSurrogate() && i + 1 < s.length && s[i + 1].isLowSurrogate() -> { sb.append(c).append(s[i + 1]); i++ }
                c.isSurrogate() -> sb.append("\\u%04x".format(c.code))
                else -> sb.append(c)
            }
            i++
        }
        sb.append('"')
    }
}

object HashChain {
    const val GENESIS = "0000000000000000000000000000000000000000000000000000000000000000"

    /** sha256(prevHash + "\n" + seq + "\n" + canonicalJson(event)), hex. Same formula as the TS server. */
    fun hash(prevHash: String, seq: Long, canonicalEvent: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest("$prevHash\n$seq\n$canonicalEvent".toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }
}
