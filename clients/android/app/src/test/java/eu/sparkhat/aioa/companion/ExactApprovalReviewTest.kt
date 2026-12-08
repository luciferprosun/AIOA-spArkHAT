package eu.sparkhat.aioa.companion

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class ExactApprovalReviewTest {
    // Public test vectors only. Python verifies the same canonical SHA-256.
    private val hostSpki =
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEXsvk0aYzCkTI9++VHUvxZebGtyHvramF+0FmG8bn/WyHNGQMSZj/fjdLBs4aZKLs2CqwNjhPuD2aebEnon1QMg=="
    private val transportSpki =
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEfPJ7GI0DT36KUjgDBLUaw8CJaeJ38hs1pgtI/EdmmXgHd1UQ247QQCk9msafdDDbun2t5jzpgimeBLedInhz0Q=="
    private val approvalSpki =
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEaxfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpZP40Li/hp/m47n60p8D54WK84zV2sxXs7LtkBoN79R9Q=="
    private val review = ExactApprovalReview(
        ownerScopeDigest = "441e24fc46da1e1f70b92cae1316482a2e50016dc18c9c755462fdd61cb2a52f",
        hostId = "2b985badf1bac8293f6b92e8c0acc1139bc5a5ecbbf97a6271dcf0d4f6c68af6",
        deviceId = "dc0ce633dbcc913dafafa4b89ac44d8ce683fdfc3f60c8bdf21213b9f2b534ba",
        approvalKeyDigest = "5cd252fb0ce8932436faf8ccd1040981b89ee4ad6b9fe9e2a2b7e71aacb27cd3",
        sourceSha = "4".repeat(40),
        capsuleDigest = "5".repeat(64),
        coreInstance = "6".repeat(64),
        admissionGeneration = 1,
        epoch = 2,
        grantId = "a".repeat(32),
        sessionId = "b".repeat(32),
        warrantDigest = "8".repeat(64),
        operationClass = ExactApprovalReview.OperationClass.GITHUB_COLLABORATION_WRITE_V1,
        targetDigest = "7".repeat(64),
        operationDigest = "9".repeat(64),
        moneyNano = 30,
        riskUnits = 3,
        nonce = "c".repeat(32),
        issuedAt = 105,
        expiresAt = 145,
    )

    @Test fun canonicalReviewMatchesPythonVector() {
        assertEquals("407c0e5bcbfa26978d0224164ad2cce9981bdaa71bb410016ea2053763bb5a41",
            Wire.sha(review.canonicalBytes()))
    }

    @Test fun canonicalV2ReviewMatchesPythonVector() {
        val v2 = ExactApprovalReviewV2(review, 2, "d".repeat(64))
        assertEquals("bb0a3ae8508bd8cdecc28a2a4479be0840a9c924a63403a4ce7fa24a07f44e38",
            Wire.sha(v2.canonicalBytes()))
        assertThrows(IllegalArgumentException::class.java) { v2.copy(enrollmentGeneration = 0) }
        assertThrows(IllegalArgumentException::class.java) { v2.copy(grantDigest = "D".repeat(64)) }
    }

    @Test fun rejectsWrongHostBindingAndTransportKeyAsApprovalKey() {
        val host = TrustedHost("https://fixture.invalid", "unused", hostSpki, review.sourceSha,
            review.capsuleDigest, review.ownerScopeDigest)
        review.requireBinding(host, transportSpki, approvalSpki)
        assertThrows(IllegalArgumentException::class.java) {
            review.requireBinding(host.copy(source = "f".repeat(40)), transportSpki, approvalSpki)
        }
        assertThrows(IllegalArgumentException::class.java) {
            review.requireBinding(host, transportSpki, transportSpki)
        }
    }

    @Test fun refusesExpiryAndClockRollback() {
        review.requireFresh(110, 108)
        assertThrows(IllegalArgumentException::class.java) { review.requireFresh(145, 110) }
        assertThrows(IllegalArgumentException::class.java) { review.requireFresh(109, 110) }
        assertThrows(IllegalArgumentException::class.java) { review.copy(expiresAt = 166) }
    }

    @Test fun refusesUnsupportedSdkOrUnavailableStrongBiometrics() {
        assertThrows(IllegalStateException::class.java) {
            requireApprovalBiometrics(29) { throw AssertionError("Platform check ran on unsupported API") }
        }
        assertThrows(IllegalStateException::class.java) { requireApprovalBiometrics(30) { false } }
        var checked = false
        requireApprovalBiometrics(30) {
            checked = true
            true
        }
        assertTrue(checked)
    }
}
