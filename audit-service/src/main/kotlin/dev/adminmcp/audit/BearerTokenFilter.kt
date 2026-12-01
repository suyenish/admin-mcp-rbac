package dev.adminmcp.audit

import jakarta.servlet.FilterChain
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import org.springframework.boot.context.properties.ConfigurationProperties
import org.springframework.stereotype.Component
import org.springframework.web.filter.OncePerRequestFilter
import java.security.MessageDigest

@ConfigurationProperties("audit")
data class AuditProperties(val token: String) {
    init {
        require(token.length >= 16) { "audit.token (AUDIT_SERVICE_TOKEN) must be at least 16 characters" }
    }
}

/** Every request under /api/ needs `Authorization: Bearer <audit.token>`. Compared in constant time. */
@Component
class BearerTokenFilter(props: AuditProperties) : OncePerRequestFilter() {
    private val expected = props.token.toByteArray(Charsets.UTF_8)

    override fun shouldNotFilter(request: HttpServletRequest) = !request.requestURI.startsWith("/api/")

    override fun doFilterInternal(request: HttpServletRequest, response: HttpServletResponse, chain: FilterChain) {
        val presented = request.getHeader("Authorization")?.removePrefix("Bearer ")?.toByteArray(Charsets.UTF_8)
        if (presented == null || !MessageDigest.isEqual(presented, expected)) {
            response.status = HttpServletResponse.SC_UNAUTHORIZED
            response.contentType = "application/json"
            response.writer.write("""{"error":"unauthorized"}""")
            return
        }
        chain.doFilter(request, response)
    }
}
