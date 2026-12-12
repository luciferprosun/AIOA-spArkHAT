package eu.sparkhat.aioa.companion

import android.annotation.TargetApi
import android.app.Activity
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal
import android.os.Looper
import android.os.SystemClock
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.atomic.AtomicBoolean

/** Local-only approval key. No Activity, pairing flow or transport calls this yet. */
internal class ApprovalIdentity(
    private val trustedHosts: TrustedHostStore,
    private val transportIdentity: TransportIdentity,
) {
    /** Provisioning is a separate, explicit local action. Only the public key leaves the store. */
    fun provisionLocal(activity: Activity): String {
        requireSupported(activity)
        return synchronized(keyLock) {
            val store = openStore()
            if (!store.containsAlias(ALIAS)) {
                KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER).apply {
                    initialize(approvalSpec())
                }.generateKeyPair()
            }
            readKey(store).spki
        }
    }

    /**
     * The caller must display an independently authenticated exact review before invoking this.
     * Each call gets one Keystore signing operation, tied to this prompt's CryptoObject.
     */
    fun authenticateReview(
        activity: Activity,
        review: ExactApprovalReview,
        onResult: (Result<String>) -> Unit,
    ): CancellationSignal = authenticateReview(activity, review, review.canonicalBytes(), onResult)

    /** The caller must independently verify and display the complete v2 statement. */
    fun authenticateReview(
        activity: Activity,
        review: ExactApprovalReviewV2,
        onResult: (Result<String>) -> Unit,
    ): CancellationSignal = authenticateReview(activity, review.review, review.canonicalBytes(), onResult)

    private fun authenticateReview(
        activity: Activity,
        review: ExactApprovalReview,
        reviewedBytes: ByteArray,
        onResult: (Result<String>) -> Unit,
    ): CancellationSignal {
        val cancellation = CancellationSignal()
        val finished = AtomicBoolean()
        fun complete(result: Result<String>) {
            if (finished.compareAndSet(false, true)) onResult(result)
        }

        try {
            requireSupported(activity)
            val snapshot = trustedHosts.snapshot()
            val record = checkNotNull(snapshot.record)
            check(record.trusted && !snapshot.invalid)
            val key = synchronized(keyLock) { readKey(openStore()) }
            review.requireBinding(record.host, transportIdentity.spki, key.spki)
            val firstWall = System.currentTimeMillis()
            review.requireFresh(firstWall / 1000)
            val started = SystemClock.elapsedRealtime()
            // The typed review's 60-second remaining window also bounds the prompt if wall time stalls.
            val remainingMillis = (review.expiresAt - firstWall / 1000) * 1000 - firstWall % 1000
            val signer = Signature.getInstance("SHA256withECDSA").apply { initSign(key.privateKey) }

            startPrompt(activity, cancellation, signer, object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    complete(Result.failure(IllegalStateException("APPROVAL_AUTHENTICATION_FAILED")))
                }

                @TargetApi(30)
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    if (finished.get()) return
                    val signature = runCatching {
                        val wall = System.currentTimeMillis()
                        val elapsed = SystemClock.elapsedRealtime() - started
                        check(!cancellation.isCanceled && !activity.isFinishing && !activity.isDestroyed &&
                            trustedHosts.snapshot() == snapshot && wall >= firstWall &&
                            elapsed in 0 until remainingMillis)
                        review.requireFresh(wall / 1000, firstWall / 1000)
                        val authenticated = result.cryptoObject?.signature
                        check(result.authenticationType == BiometricPrompt.AUTHENTICATION_RESULT_TYPE_BIOMETRIC &&
                            authenticated === signer)
                        signer.update(reviewedBytes)
                        Wire.b64(signer.sign())
                    }
                    complete(signature)
                }
            })
        } catch (_: Exception) {
            complete(Result.failure(IllegalStateException("APPROVAL_UNAVAILABLE")))
        }
        return cancellation
    }

    private fun requireSupported(activity: Activity) {
        check(Looper.myLooper() == Looper.getMainLooper() && !activity.isFinishing && !activity.isDestroyed)
        requireApprovalBiometrics(Build.VERSION.SDK_INT) { strongBiometricAvailable(activity) }
    }

    @TargetApi(30)
    private fun strongBiometricAvailable(activity: Activity): Boolean =
        activity.getSystemService(BiometricManager::class.java)
            ?.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS

    @TargetApi(30)
    private fun approvalSpec() = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
        .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
        .setDigests(KeyProperties.DIGEST_SHA256)
        .setUserAuthenticationRequired(true)
        .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        .setInvalidatedByBiometricEnrollment(true)
        .build()

    @TargetApi(30)
    private fun readKey(store: KeyStore): ApprovalKey {
        val privateKey = store.getKey(ALIAS, null) as? PrivateKey ?: error("APPROVAL_KEY_MISSING")
        val info = KeyFactory.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER)
            .getKeySpec(privateKey, KeyInfo::class.java)
        check(privateKey.encoded == null && info.isInsideSecureHardware &&
            info.isUserAuthenticationRequired && info.isUserAuthenticationRequirementEnforcedBySecureHardware &&
            info.userAuthenticationType == KeyProperties.AUTH_BIOMETRIC_STRONG &&
            info.userAuthenticationValidityDurationSeconds == -1 &&
            info.purposes == KeyProperties.PURPOSE_SIGN)
        val spki = Wire.b64(checkNotNull(store.getCertificate(ALIAS)).publicKey.encoded)
        Wire.publicKey(spki)
        check(spki != transportIdentity.spki)
        return ApprovalKey(privateKey, spki)
    }

    @TargetApi(30)
    private fun startPrompt(
        activity: Activity,
        cancellation: CancellationSignal,
        signer: Signature,
        callback: BiometricPrompt.AuthenticationCallback,
    ) {
        BiometricPrompt.Builder(activity)
            .setTitle("Authenticate exact operation review")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setConfirmationRequired(true)
            .setNegativeButton("Cancel", activity.mainExecutor) { _, _ -> cancellation.cancel() }
            .build()
            .authenticate(BiometricPrompt.CryptoObject(signer), cancellation, activity.mainExecutor, callback)
    }

    private class ApprovalKey(val privateKey: PrivateKey, val spki: String)

    private companion object {
        const val PROVIDER = "AndroidKeyStore"
        const val ALIAS = "aioa-mobile-exact-approval-p256-v1"
        val keyLock = Any()
        fun openStore() = KeyStore.getInstance(PROVIDER).apply { load(null) }
    }
}
