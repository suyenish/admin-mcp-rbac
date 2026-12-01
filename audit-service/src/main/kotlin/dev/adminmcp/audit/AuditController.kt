package dev.adminmcp.audit

import org.springframework.http.HttpStatus
import org.springframework.http.ResponseEntity
import org.springframework.web.bind.annotation.ExceptionHandler
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController

@RestController
@RequestMapping("/api/audit")
class AuditController(private val service: AuditService) {

    /** 201 for a new record, 200 when the same event id was already recorded (safe retry). */
    @PostMapping("/events")
    fun append(@RequestBody request: AuditEventRequest): ResponseEntity<Map<String, Any?>> {
        val result = service.append(request)
        return ResponseEntity.status(if (result.created) HttpStatus.CREATED else HttpStatus.OK).body(result.record)
    }

    @GetMapping("/events")
    fun query(
        @RequestParam(required = false) actorId: String?,
        @RequestParam(required = false) tool: String?,
        @RequestParam(required = false) outcome: String?,
        @RequestParam(defaultValue = "50") limit: Int,
    ): List<Map<String, Any?>> = service.query(AuditQuery(actorId, tool, outcome, limit.coerceIn(1, 500)))

    @GetMapping("/verify")
    fun verify(): VerifyResult = service.verify()

    @ExceptionHandler(ValidationException::class)
    fun badRequest(e: ValidationException) = ResponseEntity.badRequest().body(mapOf("error" to "invalid_event", "message" to e.message))

    @ExceptionHandler(ConflictException::class)
    fun conflict(e: ConflictException) = ResponseEntity.status(HttpStatus.CONFLICT).body(mapOf("error" to "conflict", "message" to e.message))
}
