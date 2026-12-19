package eu.sparkhat.aioa.companion

import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

internal data class ExactApprovalReview(
    val ownerScopeDigest: String,
    val hostId: String,
    val deviceId: String,
    val approvalKeyDigest: String,
    val sourceSha: String,
    val capsuleDigest: String,
    val coreInstance: String,
    val admissionGeneration: Long,
    val epoch: Long,
    val grantId: String,
    val sessionId: String,
    val warrantDigest: String,
    val operationClass: OperationClass,
    val targetDigest: String,
    val operationDigest: String,
    val moneyNano: Long,
    val riskUnits: Long,
    val nonce: String,
    val issuedAt: Long,
    val expiresAt: Long,
) {
    enum class OperationClass { GITHUB_COLLABORATION_WRITE_V1 }

    init {
        require(listOf(ownerScopeDigest, hostId, deviceId, approvalKeyDigest, capsuleDigest,
            coreInstance, warrantDigest, targetDigest, operationDigest).all(Wire.hex64::matches))
        require(listOf(grantId, sessionId, nonce).all(Wire.hex32::matches))
        require(Wire.sha40.matches(sourceSha))
        require(listOf(admissionGeneration, epoch).all { it in 1L..MAX_WIRE_INT })
        require(listOf(moneyNano, riskUnits, issuedAt, expiresAt).all { it in 0L..MAX_WIRE_INT })
        require(expiresAt - issuedAt in 1L..60L)
    }

    fun requireBinding(host: TrustedHost, transportSpki: String, approvalSpki: String) {
        require(host.audience == hostId && host.ownerScope == ownerScopeDigest &&
            host.source == sourceSha && host.capsule == capsuleDigest)
        require(transportSpki != approvalSpki && Wire.sha(Wire.decode(transportSpki)) == deviceId &&
            Wire.sha(Wire.decode(approvalSpki)) == approvalKeyDigest)
    }

    fun requireFresh(now: Long, firstObserved: Long = now) {
        require(now >= firstObserved && now in issuedAt until expiresAt)
    }

    fun canonicalBytes() = Wire.canonical(payload())

    fun payload() = buildJsonObject {
        put("schema", SCHEMA)
        put("owner_scope_digest", ownerScopeDigest)
        put("host_id", hostId)
        put("device_id", deviceId)
        put("approval_key_digest", approvalKeyDigest)
        put("source_sha", sourceSha)
        put("capsule_digest", capsuleDigest)
        put("core_instance", coreInstance)
        put("admission_generation", admissionGeneration)
        put("epoch", epoch)
        put("grant_id", grantId)
        put("session_id", sessionId)
        put("warrant_digest", warrantDigest)
        put("operation_class", operationClass.name)
        put("target_digest", targetDigest)
        put("operation_digest", operationDigest)
        put("money_nano", moneyNano)
        put("risk_units", riskUnits)
        put("nonce", nonce)
        put("issued_at", issuedAt)
        put("expires_at", expiresAt)
    }

    companion object {
        const val SCHEMA = "aioa.mobile.exact-operation-review.v1"
        private const val MAX_WIRE_INT = 9007199254740991L
    }
}

internal data class ExactApprovalReviewV2(
    val review: ExactApprovalReview,
    val enrollmentGeneration: Long,
    val grantDigest: String,
) {
    init {
        require(enrollmentGeneration in 1L..9007199254740991L)
        require(Wire.hex64.matches(grantDigest))
    }

    fun canonicalBytes() = Wire.canonical(buildJsonObject {
        put("schema", "aioa.mobile.exact-operation-review.v2")
        put("review", review.payload())
        put("enrollment_generation", enrollmentGeneration)
        put("grant_digest", grantDigest)
    })
}

/** API 30 is the first platform path used for an explicit auth-per-use strong biometric key. */
internal fun requireApprovalBiometrics(sdk: Int, available: () -> Boolean) {
    check(sdk >= 30 && available()) { "APPROVAL_BIOMETRIC_UNAVAILABLE" }
}
