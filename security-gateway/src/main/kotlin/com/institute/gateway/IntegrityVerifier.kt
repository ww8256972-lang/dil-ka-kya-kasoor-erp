package com.institute.gateway

import com.google.auth.oauth2.GoogleCredentials
import io.ktor.client.HttpClient
import io.ktor.client.call.body
import io.ktor.client.request.bearerAuth
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.http.ContentType
import io.ktor.http.contentType
import io.ktor.http.isSuccess
import kotlinx.serialization.Serializable
import java.time.Instant
import java.util.Base64

@Serializable
data class DecodeIntegrityRequest(
    val integrity_token: String,
)

@Serializable
data class RequestDetailsPayload(
    val requestHash: String? = null,
    val timestampMillis: String? = null,
)

@Serializable
data class AppIntegrityPayload(
    val appRecognitionVerdict: String? = null,
    val packageName: String? = null,
    // Google Play Integrity certificateSha256Digest values are commonly base64; hex is also accepted.
    // Direct Release APKs may be UNRECOGNIZED_VERSION while still carrying the official signing cert.
    val certificateSha256Digest: List<String> = emptyList(),
)

@Serializable
data class DeviceIntegrityPayload(
    val deviceRecognitionVerdict: List<String> = emptyList(),
)

@Serializable
data class TokenPayloadExternal(
    val requestDetails: RequestDetailsPayload? = null,
    val appIntegrity: AppIntegrityPayload? = null,
    val deviceIntegrity: DeviceIntegrityPayload? = null,
)

@Serializable
data class DecodeIntegrityResponse(
    val tokenPayloadExternal: TokenPayloadExternal? = null,
)

interface PlayIntegrityDecoder {
    suspend fun decode(integrityToken: String): TokenPayloadExternal?
}

class GooglePlayIntegrityDecoder(
    private val http: HttpClient,
    private val packageName: String,
    private val credentialsProvider: () -> GoogleCredentials? = {
        runCatching {
            GoogleCredentials.getApplicationDefault()
                .createScoped("https://www.googleapis.com/auth/playintegrity")
        }.getOrNull()
    },
) : PlayIntegrityDecoder {
    override suspend fun decode(integrityToken: String): TokenPayloadExternal? {
        if (packageName.isBlank() || integrityToken.isBlank()) return null
        val creds = credentialsProvider() ?: return null
        val accessToken = runCatching {
            creds.refreshIfExpired()
            creds.accessToken?.tokenValue
        }.getOrNull() ?: return null

        return runCatching {
            val resp = http.post("https://playintegrity.googleapis.com/v1/$packageName:decodeIntegrityToken") {
                bearerAuth(accessToken)
                contentType(ContentType.Application.Json)
                setBody(DecodeIntegrityRequest(integrityToken))
            }
            if (!resp.status.isSuccess()) return null
            resp.body<DecodeIntegrityResponse>().tokenPayloadExternal
        }.getOrNull()
    }
}

class IntegrityVerifier(
    private val decoder: PlayIntegrityDecoder,
    val expectedPackageName: String,
    private val nowMs: () -> Long = { System.currentTimeMillis() },
    // DIRECT RELEASE APK SIDELOADING ONLY. Default true for this institute; env-configurable.
    // Never require PLAY_RECOGNIZED / com.android.vending when this is true. Strict cert +
    // package + device-integrity + hardware-attestation checks below STILL fail closed.
    val allowDirectApkDistribution: Boolean =
        System.getenv("ALLOW_DIRECT_APK_DISTRIBUTION")
            ?.trim()
            ?.takeIf { it.isNotEmpty() }
            ?.equals("true", ignoreCase = true)
            ?: true,
    // Comma/space separated allowlist of official release signing cert SHA-256 digests (hex or base64).
    // Empty -> no signing-cert match -> UNTRUSTED (fail closed).
    val expectedReleaseCertSha256: Set<String> = parseExpectedReleaseCertSha256(
        System.getenv("EXPECTED_RELEASE_CERT_SHA256").orEmpty(),
    ),
) {
    init {
        // Explicit env value wins; malformed boolean never silently enables. Default true only
        // when unset. `allowDirectApkDistribution` is additive and does NOT relax cert checks.
    }

    /**
     * Evaluates Play Integrity verdict + device hardware attestation level into an ordered [Tier].
     * Fails closed to [Tier.UNTRUSTED] if token missing/malformed/expired/wrong package, signing
     * certificate SHA-256 not in [expectedReleaseCertSha256], device integrity fails, or attestation
     * chain was invalid (not enrolled / revoked / software-only for strong tiers).
     *
     * Direct Release APK mode ([allowDirectApkDistribution]):
     * `appRecognitionVerdict == "UNRECOGNIZED_VERSION"` is NOT rejected by itself. Trust is promoted
     * via Android Hardware Key Attestation ([AttestationLevel.TRUSTED_ENVIRONMENT]/[AttestationLevel.STRONGBOX])
     * AND/OR official signing-cert SHA-256 match, plus `MEETS_DEVICE_INTEGRITY`/`MEETS_BASIC_INTEGRITY`
     * (or `MEETS_STRONG_INTEGRITY`). STRICT FAIL-CLOSED: wrong cert SHA-256, package mismatch,
     * no device integrity, forged attestation, revoked device -> [Tier.UNTRUSTED].
     */
    suspend fun tierFor(
        device: EnrolledDevice,
        integrityTokenHeader: String?,
        maxIntegrityAgeSec: Long,
        expectedRequestHash: String? = null,
    ): Tier {
        if (integrityTokenHeader.isNullOrBlank()) return Tier.UNTRUSTED

        val payload = decoder.decode(integrityTokenHeader) ?: return Tier.UNTRUSTED
        val reqDetails = payload.requestDetails ?: return Tier.UNTRUSTED

        val tsMillis = reqDetails.timestampMillis?.toLongOrNull() ?: return Tier.UNTRUSTED
        val ageSec = (nowMs() - tsMillis) / 1000L
        if (ageSec < -60L || ageSec > maxIntegrityAgeSec) return Tier.UNTRUSTED

        if (!expectedRequestHash.isNullOrBlank() && reqDetails.requestHash != expectedRequestHash) {
            return Tier.UNTRUSTED
        }

        val appIntegrity = payload.appIntegrity ?: return Tier.UNTRUSTED
        val appVerdict = appIntegrity.appRecognitionVerdict

        // STRICT package binding: blank package or mismatch -> reject. Never Play-only-trust.
        if (expectedPackageName.isBlank()) return Tier.UNTRUSTED
        if (appIntegrity.packageName != expectedPackageName) return Tier.UNTRUSTED

        // STRICT signing-certificate SHA-256 allowlist. `UNRECOGNIZED_VERSION` does NOT bypass.
        val appCerts = appIntegrity.certificateSha256Digest
            .mapNotNull(::normalizeCertSha256)
            .toSet()
        val enrolledCert = device.releaseCertSha256?.let(::normalizeCertSha256)
        val presentedCerts = appCerts + listOfNotNull(enrolledCert)
        if (expectedReleaseCertSha256.isEmpty()) return Tier.UNTRUSTED
        // If appIntegrity presents cert digest(s), those must match. Enrolled verified cert is
        // fallback only when appIntegrity presents none. A repackaged app with wrong cert cannot
        // be rescued by an older enrolled cert.
        val signingCertMatch = if (appCerts.isNotEmpty()) {
            appCerts.any { it in expectedReleaseCertSha256 }
        } else {
            listOfNotNull(enrolledCert).any { it in expectedReleaseCertSha256 }
        }
        if (!signingCertMatch) return Tier.UNTRUSTED

        // Device integrity must not fail completely.
        val verdicts = payload.deviceIntegrity?.deviceRecognitionVerdict.orEmpty().toSet()
        val hasDeviceIntegrity =
            "MEETS_STRONG_INTEGRITY" in verdicts ||
                "MEETS_DEVICE_INTEGRITY" in verdicts ||
                "MEETS_BASIC_INTEGRITY" in verdicts
        if (!hasDeviceIntegrity) return Tier.UNTRUSTED

        val hardwareAttested =
            device.attestationLevel == AttestationLevel.TRUSTED_ENVIRONMENT ||
                device.attestationLevel == AttestationLevel.STRONGBOX
        // hardware attestation OR signing-cert match; signing-cert match is already required above.
        if (!hardwareAttested && !signingCertMatch) return Tier.UNTRUSTED

        if (device.revokedAt != null) return Tier.UNTRUSTED

        val officialDirectReleaseApk = allowDirectApkDistribution && appVerdict == "UNRECOGNIZED_VERSION"
        val officialPlayRecognized = appVerdict == "PLAY_RECOGNIZED"
        if (!officialDirectReleaseApk && !officialPlayRecognized) return Tier.UNTRUSTED

        val playTier = when {
            "MEETS_STRONG_INTEGRITY" in verdicts -> Tier.STRONG
            "MEETS_DEVICE_INTEGRITY" in verdicts -> Tier.DEVICE
            "MEETS_BASIC_INTEGRITY" in verdicts -> Tier.BASIC
            else -> Tier.UNTRUSTED
        }

        // Hardware attestation floor: STRONG requires hardware-backed TEE/StrongBox enrollment.
        return if (playTier == Tier.STRONG && !hardwareAttested) Tier.DEVICE else playTier
    }

    fun fallbackDeviceBaseline(device: EnrolledDevice): Tier = when (device.attestationLevel) {
        AttestationLevel.STRONGBOX, AttestationLevel.TRUSTED_ENVIRONMENT -> Tier.BASIC
        AttestationLevel.SOFTWARE -> Tier.UNTRUSTED
    }

    companion object {
        fun parseExpectedReleaseCertSha256(raw: String): Set<String> =
            raw.split(Regex("[\\s,;]+"))
                .mapNotNull(::normalizeCertSha256)
                .toSet()

        fun normalizeCertSha256(raw: String?): String? {
            if (raw.isNullOrBlank()) return null
            val trimmed = raw.trim().removePrefix("sha256/").removePrefix("SHA256/").trim()
            val noColons = trimmed.replace(":", "").lowercase()
            if (noColons.length == 64 && noColons.all { it in '0'..'9' || it in 'a'..'f' }) return noColons

            // Google Play Integrity often emits base64 SHA-256; convert to hex for allowlist compare.
            val decoders = listOf(
                Base64.getDecoder(),
                Base64.getUrlDecoder(),
                Base64.getMimeDecoder(),
            )
            for (decoder in decoders) {
                val bytes = runCatching { decoder.decode(trimmed) }.getOrNull() ?: continue
                // Google emits base64 SHA-256; normalize the 32-byte digest to lowercase hex.
                if (bytes.size == 32) return bytes.joinToString("") { "%02x".format(it) }
            }
            return null
        }
    }
}

enum class AttestationLevel {
    SOFTWARE,
    TRUSTED_ENVIRONMENT,
    STRONGBOX,
}

data class EnrolledDevice(
    val id: String,
    val userId: String,
    val pubkeyJkt: String,
    val pubkeyJwkJson: String,
    val attestationLevel: AttestationLevel,
    val osPatchLevel: String?,
    val enrolledAt: Instant,
    val lastSeen: Instant?,
    val revokedAt: Instant?,
    // Official APK signing certificate SHA-256 (hex) verified at enrollment / attestationApplicationId.
    val releaseCertSha256: String? = null,
)
