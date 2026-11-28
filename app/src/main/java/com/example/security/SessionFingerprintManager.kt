package com.example.security

import android.annotation.SuppressLint
import android.content.Context
import android.os.Build
import android.provider.Settings
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec

/**
 * Role-Based Session Fingerprint & Token Replay Protection (`SessionFingerprintManager.kt`).
 *
 * Binds every authenticated portal session (`ADMIN`, `TEACHER`, `STUDENT`, `PARENT`) to a
 * deterministic hardware/device fingerprint (`ANDROID_ID` + `Build.BOARD` + `Build.MODEL`
 * + `Keystore Installation Key`). If a session token or credential payload is copied to another
 * device or replayed with an altered role claim, the HMAC-SHA256 fingerprint check rejects it.
 */
const val DEFAULT_SESSION_TTL_MS = 24L * 3600L * 1000L // 24 hours

data class BoundSessionEnvelope(
    val uid: String,
    val username: String,
    val roleKey: String,
    val linkedEntityId: String,
    val deviceFingerprintHash: String,
    val issuedAtEpochMs: Long,
    val expiryEpochMs: Long = issuedAtEpochMs + DEFAULT_SESSION_TTL_MS,
    val nonce: String = java.util.UUID.randomUUID().toString(),
    val hmacSeal: String
)

object SessionFingerprintManager {
    private const val SEAL_ALGO = "HmacSHA256"
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val HMAC_KEY_ALIAS = "wci_session_envelope_hmac_v2"
    private const val FALLBACK_SECRET_PREF_KEY = "wci_session_install_hmac_seed_v2"

    private val consumedNonces = java.util.concurrent.ConcurrentHashMap<String, Long>()
    private val revokedTokens = java.util.concurrent.ConcurrentHashMap<String, Long>()

    @Volatile
    private var inMemoryFallbackKey: SecretKey? = null

    @SuppressLint("HardwareIds")
    fun computeDeviceHardwareFingerprint(context: Context): String {
        val androidId = runCatching {
            Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID)
        }.getOrDefault("unknown_android_id")

        val rawSpec = buildString {
            append(androidId)
            append("|")
            append(Build.MANUFACTURER)
            append("|")
            append(Build.MODEL)
            append("|")
            append(Build.BOARD)
            append("|")
            append(Build.VERSION.SDK_INT)
        }
        val digest = MessageDigest.getInstance("SHA-256").digest(rawSpec.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }.take(32)
    }

    fun captureCurrentDeviceFingerprint(context: Context): String =
        computeDeviceHardwareFingerprint(context)

    /**
     * Creates a cryptographically sealed `BoundSessionEnvelope` tied to the current device's
     * hardware fingerprint and user role.
     */
    fun issueBoundSessionEnvelope(
        context: Context,
        uid: String,
        username: String,
        roleKey: String,
        linkedEntityId: String,
        ttlMs: Long = DEFAULT_SESSION_TTL_MS,
        nonce: String = java.util.UUID.randomUUID().toString()
    ): BoundSessionEnvelope {
        val deviceFp = computeDeviceHardwareFingerprint(context)
        val nowMs = System.currentTimeMillis()
        val expiryMs = nowMs + ttlMs
        val seal = computeEnvelopeHmac(
            context = context,
            uid = uid,
            username = username,
            roleKey = roleKey,
            linkedEntityId = linkedEntityId,
            deviceFp = deviceFp,
            issuedAtEpochMs = nowMs,
            expiryEpochMs = expiryMs,
            nonce = nonce
        )
        return BoundSessionEnvelope(
            uid = uid,
            username = username,
            roleKey = roleKey,
            linkedEntityId = linkedEntityId,
            deviceFingerprintHash = deviceFp,
            issuedAtEpochMs = nowMs,
            expiryEpochMs = expiryMs,
            nonce = nonce,
            hmacSeal = seal
        )
    }

    /**
     * Verifies that the session envelope has not been tampered with, replayed on a different
     * physical device, expired, replayed with a consumed nonce, or escalated to another role (e.g., `student` -> `admin`).
     */
    fun verifySessionEnvelope(
        context: Context,
        envelope: BoundSessionEnvelope,
        expectedRoleKey: String,
        nowEpochMs: Long = System.currentTimeMillis(),
        rejectReplay: Boolean = true
    ): Boolean {
        // 1. Role match: fail closed on role tampering / escalation
        if (!envelope.roleKey.equals(expectedRoleKey, ignoreCase = true)) return false

        // 2. Expiration and clock drift verification
        if (nowEpochMs > envelope.expiryEpochMs || envelope.issuedAtEpochMs > (nowEpochMs + 60_000L)) {
            return false
        }

        // 3. Revocation check
        if (revokedTokens.containsKey(envelope.nonce) || revokedTokens.containsKey(envelope.uid)) {
            return false
        }

        // 4. Nonce replay protection
        if (rejectReplay) {
            if (envelope.nonce.isBlank()) return false
            val prev = consumedNonces.putIfAbsent(envelope.nonce, nowEpochMs)
            if (prev != null) {
                return false // REPLAYED NONCE - reject
            }
        }

        // 5. Device fingerprint match
        val currentDeviceFp = computeDeviceHardwareFingerprint(context)
        if (!MessageDigest.isEqual(
                currentDeviceFp.toByteArray(Charsets.UTF_8),
                envelope.deviceFingerprintHash.toByteArray(Charsets.UTF_8)
            )
        ) {
            return false
        }

        // 6. HMAC seal verification
        val expectedSeal = computeEnvelopeHmac(
            context = context,
            uid = envelope.uid,
            username = envelope.username,
            roleKey = envelope.roleKey,
            linkedEntityId = envelope.linkedEntityId,
            deviceFp = envelope.deviceFingerprintHash,
            issuedAtEpochMs = envelope.issuedAtEpochMs,
            expiryEpochMs = envelope.expiryEpochMs,
            nonce = envelope.nonce
        )
        return MessageDigest.isEqual(
            expectedSeal.toByteArray(Charsets.UTF_8),
            envelope.hmacSeal.toByteArray(Charsets.UTF_8)
        )
    }

    fun revokeSession(nonceOrUid: String) {
        if (nonceOrUid.isNotBlank()) {
            revokedTokens[nonceOrUid] = System.currentTimeMillis()
        }
    }

    fun clearReplayCacheForTests() {
        consumedNonces.clear()
        revokedTokens.clear()
    }

    private fun getOrCreateSigningKey(context: Context): SecretKey {
        // 1. Prefer AndroidKeyStore non-exportable HMAC-SHA256 key on physical/emulator Android devices
        runCatching {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            (ks.getEntry(HMAC_KEY_ALIAS, null) as? KeyStore.SecretKeyEntry)?.secretKey?.let {
                return it
            }
            val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, ANDROID_KEYSTORE)
            keyGen.init(
                KeyGenParameterSpec.Builder(HMAC_KEY_ALIAS, KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY)
                    .setKeySize(256)
                    .build()
            )
            return keyGen.generateKey()
        }

        // 2. EncryptedPreferences-backed installation key fallback (for Robolectric/JVM tests only)
        inMemoryFallbackKey?.let { return it }
        synchronized(this) {
            inMemoryFallbackKey?.let { return it }
            val prefs = HardwareKeystoreVault.openEncryptedPreferences(context.applicationContext ?: context)
            val existingB64 = prefs.getString(FALLBACK_SECRET_PREF_KEY, null)
            val keyBytes = if (!existingB64.isNullOrBlank()) {
                Base64.decode(existingB64, Base64.NO_WRAP)
            } else {
                ByteArray(32).also {
                    SecureRandom().nextBytes(it)
                    prefs.edit().putString(
                        FALLBACK_SECRET_PREF_KEY,
                        Base64.encodeToString(it, Base64.NO_WRAP)
                    ).apply()
                }
            }
            return SecretKeySpec(keyBytes, SEAL_ALGO).also { inMemoryFallbackKey = it }
        }
    }

    fun computeEnvelopeHmac(
        context: Context,
        uid: String,
        username: String,
        roleKey: String,
        linkedEntityId: String,
        deviceFp: String,
        issuedAtEpochMs: Long,
        expiryEpochMs: Long = issuedAtEpochMs + DEFAULT_SESSION_TTL_MS,
        nonce: String = ""
    ): String {
        val canonicalRole = roleKey.trim().lowercase()
        val payload = "$canonicalRole|$uid|$username|$linkedEntityId|$deviceFp|$issuedAtEpochMs|$expiryEpochMs|$nonce"
        val mac = Mac.getInstance(SEAL_ALGO)
        mac.init(getOrCreateSigningKey(context))
        return mac.doFinal(payload.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
    }
}
