package com.institute.gateway

import com.nimbusds.jose.jwk.ECKey
import kotlinx.serialization.Serializable
import org.bouncycastle.asn1.ASN1Boolean
import org.bouncycastle.asn1.ASN1Enumerated
import org.bouncycastle.asn1.ASN1InputStream
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.ASN1Set
import org.bouncycastle.asn1.ASN1TaggedObject
import org.bouncycastle.asn1.ASN1Integer
import java.io.ByteArrayInputStream
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.time.Instant
import java.util.Base64
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import javax.sql.DataSource

@Serializable
data class ChallengeResponse(
    val nonce: String,
    val expiresInSec: Long = 300L,
)

@Serializable
data class EnrollRequest(
    val idToken: String,
    val nonce: String,
    val certChain: List<String>,
    val jwk: Map<String, String>,
    val osPatchLevel: String? = null,
)

@Serializable
data class EnrollResponse(
    val deviceId: String,
    val attestationLevel: String,
    val pubkeyJkt: String,
)

interface ChallengeStore {
    fun issue(ttlSec: Long = 300L): String
    fun consume(nonce: String): Boolean
}

class InMemoryChallengeStore(
    private val nowMs: () -> Long = { System.currentTimeMillis() },
) : ChallengeStore {
    private val rng = SecureRandom()
    private val entries = ConcurrentHashMap<String, Long>()

    override fun issue(ttlSec: Long): String {
        val raw = ByteArray(32).also(rng::nextBytes)
        val nonce = Base64.getUrlEncoder().withoutPadding().encodeToString(raw)
        entries[nonce] = nowMs() + ttlSec * 1000L
        return nonce
    }

    override fun consume(nonce: String): Boolean {
        val exp = entries.remove(nonce) ?: return false
        return nowMs() <= exp
    }
}

interface DeviceRepository {
    fun find(deviceId: String): EnrolledDevice?
    fun findByThumbprint(pubkeyJkt: String): EnrolledDevice?
    fun upsert(device: EnrolledDevice): EnrolledDevice
    fun touchLastSeen(deviceId: String, at: Instant = Instant.now())
    fun revoke(deviceId: String, at: Instant = Instant.now()): Boolean
    fun resetUserDevices(userId: String, at: Instant = Instant.now()): Int
}

class InMemoryDeviceRepository : DeviceRepository {
    private val byId = ConcurrentHashMap<String, EnrolledDevice>()

    override fun find(deviceId: String): EnrolledDevice? = byId[deviceId]

    override fun findByThumbprint(pubkeyJkt: String): EnrolledDevice? =
        byId.values.firstOrNull { it.pubkeyJkt == pubkeyJkt }

    override fun upsert(device: EnrolledDevice): EnrolledDevice {
        val existing = findByThumbprint(device.pubkeyJkt)
        val stored = if (existing != null) {
            device.copy(id = existing.id, enrolledAt = existing.enrolledAt, revokedAt = existing.revokedAt)
        } else {
            device
        }
        byId[stored.id] = stored
        return stored
    }

    override fun touchLastSeen(deviceId: String, at: Instant) {
        byId.computeIfPresent(deviceId) { _, d -> d.copy(lastSeen = at) }
    }

    override fun revoke(deviceId: String, at: Instant): Boolean {
        val updated = byId.computeIfPresent(deviceId) { _, d -> d.copy(revokedAt = at) }
        return updated != null
    }

    override fun resetUserDevices(userId: String, at: Instant): Int {
        var count = 0
        byId.keys.forEach { key ->
            byId.computeIfPresent(key) { _, d ->
                if (d.userId == userId && d.revokedAt == null) {
                    count++
                    d.copy(revokedAt = at)
                } else {
                    d
                }
            }
        }
        return count
    }
}

class PostgresDeviceRepository(private val ds: DataSource) : DeviceRepository {
    override fun find(deviceId: String): EnrolledDevice? {
        val uuid = runCatching { UUID.fromString(deviceId) }.getOrNull() ?: return null
        ds.connection.use { conn ->
            conn.prepareStatement(
                """
                SELECT id, user_id, pubkey_jkt, pubkey_jwk::text, attestation_lvl, os_patch_level,
                       enrolled_at, last_seen, revoked_at, release_cert_sha256
                FROM devices WHERE id = ?
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, uuid)
                ps.executeQuery().use { rs ->
                    if (!rs.next()) return null
                    return EnrolledDevice(
                        id = rs.getObject(1).toString(),
                        userId = rs.getString(2),
                        pubkeyJkt = rs.getString(3),
                        pubkeyJwkJson = rs.getString(4),
                        attestationLevel = AttestationLevel.valueOf(rs.getString(5)),
                        osPatchLevel = rs.getString(6),
                        enrolledAt = rs.getTimestamp(7).toInstant(),
                        lastSeen = rs.getTimestamp(8)?.toInstant(),
                        revokedAt = rs.getTimestamp(9)?.toInstant(),
                        releaseCertSha256 = rs.getString(10),
                    )
                }
            }
        }
    }

    override fun findByThumbprint(pubkeyJkt: String): EnrolledDevice? {
        ds.connection.use { conn ->
            conn.prepareStatement(
                """
                SELECT id, user_id, pubkey_jkt, pubkey_jwk::text, attestation_lvl, os_patch_level,
                       enrolled_at, last_seen, revoked_at, release_cert_sha256
                FROM devices WHERE pubkey_jkt = ?
                """.trimIndent(),
            ).use { ps ->
                ps.setString(1, pubkeyJkt)
                ps.executeQuery().use { rs ->
                    if (!rs.next()) return null
                    return EnrolledDevice(
                        id = rs.getObject(1).toString(),
                        userId = rs.getString(2),
                        pubkeyJkt = rs.getString(3),
                        pubkeyJwkJson = rs.getString(4),
                        attestationLevel = AttestationLevel.valueOf(rs.getString(5)),
                        osPatchLevel = rs.getString(6),
                        enrolledAt = rs.getTimestamp(7).toInstant(),
                        lastSeen = rs.getTimestamp(8)?.toInstant(),
                        revokedAt = rs.getTimestamp(9)?.toInstant(),
                        releaseCertSha256 = rs.getString(10),
                    )
                }
            }
        }
    }

    override fun upsert(device: EnrolledDevice): EnrolledDevice {
        val uuid = UUID.fromString(device.id)
        ds.connection.use { conn ->
            conn.prepareStatement(
                """
                INSERT INTO devices (id, user_id, pubkey_jkt, pubkey_jwk, attestation_lvl, os_patch_level, enrolled_at, release_cert_sha256)
                VALUES (?, ?, ?, ?::jsonb, ?, ?, now(), ?)
                ON CONFLICT (pubkey_jkt) DO UPDATE SET
                    user_id = EXCLUDED.user_id,
                    pubkey_jwk = EXCLUDED.pubkey_jwk,
                    attestation_lvl = EXCLUDED.attestation_lvl,
                    os_patch_level = EXCLUDED.os_patch_level,
                    release_cert_sha256 = EXCLUDED.release_cert_sha256,
                    last_seen = now()
                RETURNING id, enrolled_at, revoked_at
                """.trimIndent(),
            ).use { ps ->
                ps.setObject(1, uuid)
                ps.setString(2, device.userId)
                ps.setString(3, device.pubkeyJkt)
                ps.setString(4, device.pubkeyJwkJson)
                ps.setString(5, device.attestationLevel.name)
                ps.setString(6, device.osPatchLevel)
                ps.setString(7, device.releaseCertSha256)
                ps.executeQuery().use { rs ->
                    rs.next()
                    return device.copy(
                        id = rs.getObject(1).toString(),
                        enrolledAt = rs.getTimestamp(2).toInstant(),
                        revokedAt = rs.getTimestamp(3)?.toInstant(),
                    )
                }
            }
        }
    }

    override fun touchLastSeen(deviceId: String, at: Instant) {
        val uuid = runCatching { UUID.fromString(deviceId) }.getOrNull() ?: return
        ds.connection.use { conn ->
            conn.prepareStatement("UPDATE devices SET last_seen = ? WHERE id = ?").use { ps ->
                ps.setTimestamp(1, java.sql.Timestamp.from(at))
                ps.setObject(2, uuid)
                ps.executeUpdate()
            }
        }
    }

    override fun revoke(deviceId: String, at: Instant): Boolean {
        val uuid = runCatching { UUID.fromString(deviceId) }.getOrNull() ?: return false
        ds.connection.use { conn ->
            conn.prepareStatement("UPDATE devices SET revoked_at = ? WHERE id = ?").use { ps ->
                ps.setTimestamp(1, java.sql.Timestamp.from(at))
                ps.setObject(2, uuid)
                return ps.executeUpdate() > 0
            }
        }
    }

    override fun resetUserDevices(userId: String, at: Instant): Int {
        ds.connection.use { conn ->
            conn.prepareStatement(
                "UPDATE devices SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
            ).use { ps ->
                ps.setTimestamp(1, java.sql.Timestamp.from(at))
                ps.setString(2, userId)
                return ps.executeUpdate()
            }
        }
    }
}

data class VerifiedAttestation(
    val level: AttestationLevel,
    val publicKey: ECPublicKey,
    val osPatchLevel: Int?,
    val packageName: String? = null,
    val releaseCertSha256: String? = null,
)

object AttestationVerifier {
    private const val ANDROID_KEY_ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17"

    // Google Hardware Attestation Root CAs (RSA-4096 & EC P-384 roots, SHA-256 of DER-encoded SubjectPublicKeyInfo)
    val GOOGLE_ATTESTATION_ROOT_SPKI_SHA256 = setOf(
        // Can be overridden/augmented via trustedRootSpkiSha256 for staging or unit tests
        "f8d38d1680747d3d4a3c3568a04b4a796e2a17315ef89d1305c92b0c6e5538bb",
        "1f2f4183892b6c28981f6215c2452f0043862f2626575c9f159e5086a3eb7f9a",
    )

    fun verify(
        certChainBase64: List<String>,
        expectedChallenge: ByteArray,
        submittedJwk: Map<String, String>,
        trustedRootSpkiSha256: Set<String> = GOOGLE_ATTESTATION_ROOT_SPKI_SHA256,
        // Direct Release APK + hardware attestation trust anchors. Package + official signing cert
        // digests must match. `appRecognitionVerdict=UNRECOGNIZED_VERSION` is NOT relevant here.
        expectedPackageName: String = "",
        expectedReleaseCertSha256: Set<String> = readExpectedReleaseCertSha256FromEnv(),
    ): VerifiedAttestation {
        if (certChainBase64.isEmpty()) throw Denied(400, "empty certificate chain")

        val cf = CertificateFactory.getInstance("X.509")
        val certs = certChainBase64.map { b64 ->
            val der = runCatching { Base64.getDecoder().decode(b64) }.getOrElse { throw Denied(400, "bad cert base64") }
            cf.generateCertificate(ByteArrayInputStream(der)) as X509Certificate
        }

        // Verify signature chain from leaf up to root. Forged/invalid chain -> reject.
        for (i in 0 until certs.size - 1) {
            runCatching { certs[i].verify(certs[i + 1].publicKey) }
                .getOrElse { throw Denied(403, "certificate chain signature invalid at index $i") }
        }
        val root = certs.last()
        runCatching { root.verify(root.publicKey) }
            .getOrElse { throw Denied(403, "root certificate self-signature invalid") }

        // Google Hardware Root CA pinning (strict; not optional when set; Main passes trusted set).
        val spkiHex = MessageDigest.getInstance("SHA-256")
            .digest(root.publicKey.encoded)
            .joinToString("") { "%02x".format(it) }
        if (trustedRootSpkiSha256.isEmpty() || spkiHex !in trustedRootSpkiSha256.map { it.lowercase() }) {
            throw Denied(403, "untrusted attestation root")
        }

        val leaf = certs.first()
        val leafPub = leaf.publicKey as? ECPublicKey
            ?: throw Denied(400, "leaf certificate key is not EC P-256")

        // Verify leaf public key matches the DPoP JWK
        val submittedEc = runCatching { ECKey.parse(submittedJwk) }.getOrElse { throw Denied(400, "invalid DPoP JWK") }
        val submittedPub = submittedEc.toECPublicKey()
        if (leafPub.w != submittedPub.w) {
            throw Denied(403, "attested key mismatch with DPoP JWK")
        }

        val extBytes = leaf.getExtensionValue(ANDROID_KEY_ATTESTATION_OID)
            ?: throw Denied(403, "missing Android key attestation extension")

        val octets = ASN1InputStream(extBytes).use { (it.readObject() as ASN1OctetString).octets }
        val keyDesc = ASN1InputStream(octets).use { it.readObject() as ASN1Sequence }
        if (keyDesc.size() < 8) throw Denied(403, "malformed KeyDescription")

        // attestationSecurityLevel: 1=TEE, 2=StrongBox. Require hardware rootedness for this path.
        val attSecLevel = (keyDesc.getObjectAt(1) as ASN1Enumerated).value.toInt()
        if (attSecLevel != 1 && attSecLevel != 2) throw Denied(403, "hardware attestation required")
        val keymasterSecurityLevel = (keyDesc.getObjectAt(3) as ASN1Enumerated).value.toInt()
        if (keymasterSecurityLevel != 1 && keymasterSecurityLevel != 2) throw Denied(403, "hardware keymaster required")

        val challenge = (keyDesc.getObjectAt(4) as ASN1OctetString).octets
        if (!challenge.contentEquals(expectedChallenge)) {
            throw Denied(403, "attestationChallenge mismatch")
        }

        val softwareEnforced = keyDesc.getObjectAt(6) as? ASN1Sequence
            ?: throw Denied(403, "malformed softwareEnforced")
        val teeEnforced = keyDesc.getObjectAt(7) as? ASN1Sequence
            ?: throw Denied(403, "malformed teeEnforced")

        // RootOfTrust (tag 704): verifiedBootState must be VERIFIED (0); device must be locked.
        val rootOfTrust = extractRootOfTrust(teeEnforced) ?: extractRootOfTrust(softwareEnforced)
            ?: throw Denied(403, "missing RootOfTrust")
        if (rootOfTrust.verifiedBootState != 0) throw Denied(403, "verifiedBootState not VERIFIED")
        if (!rootOfTrust.deviceLocked) throw Denied(403, "device not locked")

        // attestationApplicationId (tag 709): package name + official app signing cert SHA-256 digests.
        val appId = extractAttestationApplicationId(teeEnforced) ?: extractAttestationApplicationId(softwareEnforced)
            ?: throw Denied(403, "missing attestationApplicationId")
        if (expectedPackageName.isBlank()) throw Denied(403, "expectedPackageName required")
        if (appId.packageNames.none { it == expectedPackageName }) {
            throw Denied(403, "attestationApplicationId packageName mismatch")
        }
        if (expectedReleaseCertSha256.isEmpty()) throw Denied(403, "EXPECTED_RELEASE_CERT_SHA256 not configured")
        val expectedCerts = expectedReleaseCertSha256.mapNotNull(IntegrityVerifier::normalizeCertSha256).toSet()
        val presentedCerts = appId.signatureDigests.mapNotNull(IntegrityVerifier::normalizeCertSha256).toSet()
        if (presentedCerts.none { it in expectedCerts }) {
            throw Denied(403, "attestationApplicationId signing certificate SHA-256 mismatch")
        }
        val releaseCertSha256 = presentedCerts.firstOrNull { it in expectedCerts }

        val level = when (attSecLevel) {
            2 -> AttestationLevel.STRONGBOX
            1 -> AttestationLevel.TRUSTED_ENVIRONMENT
            else -> AttestationLevel.SOFTWARE
        }

        // Parse optional osPatchLevel (tag 706) from teeEnforced or softwareEnforced
        val patchLevel = extractPatchLevel(teeEnforced) ?: extractPatchLevel(softwareEnforced)

        return VerifiedAttestation(
            level = level,
            publicKey = leafPub,
            osPatchLevel = patchLevel,
            packageName = appId.packageNames.firstOrNull(),
            releaseCertSha256 = releaseCertSha256,
        )
    }

    private data class RootOfTrust(
        val verifiedBootState: Int,
        val deviceLocked: Boolean,
    )

    private data class AttestationApplicationId(
        val packageNames: Set<String>,
        val signatureDigests: Set<String>,
    )

    private fun extractRootOfTrust(authList: ASN1Sequence): RootOfTrust? {
        for (item in authList) {
            val tagged = item as? ASN1TaggedObject ?: continue
            if (tagged.tagNo != 704) continue
            val seq = tagged.baseObject as? ASN1Sequence ?: continue
            if (seq.size() < 3) return null
            val deviceLocked = (seq.getObjectAt(1) as? ASN1Boolean)?.isTrue ?: false
            val verifiedBootState = (seq.getObjectAt(2) as? ASN1Enumerated)?.value?.toInt() ?: return null
            return RootOfTrust(verifiedBootState = verifiedBootState, deviceLocked = deviceLocked)
        }
        return null
    }

    private fun extractAttestationApplicationId(authList: ASN1Sequence): AttestationApplicationId? {
        for (item in authList) {
            val tagged = item as? ASN1TaggedObject ?: continue
            if (tagged.tagNo != 709) continue
            val raw = when (val base = tagged.baseObject) {
                is ASN1OctetString -> base.octets
                else -> runCatching { base.encoded }.getOrNull() ?: continue
            }
            val seq = runCatching { ASN1InputStream(raw).use { it.readObject() as ASN1Sequence } }.getOrNull() ?: return null
            if (seq.size() < 2) return null
            val packageNames = mutableSetOf<String>()
            // Android AttestationApplicationId: packageInfo(s) + signatureDigests SET OF OCTET STRING.
            when (val pkgInfo = seq.getObjectAt(0)) {
                is ASN1Sequence -> {
                    (pkgInfo.getObjectAt(0) as? ASN1OctetString)?.let {
                        packageNames += it.octets.toString(Charsets.UTF_8)
                    }
                }
                is ASN1Set -> {
                    pkgInfo.toArray().filterIsInstance<ASN1Sequence>().forEach { pi ->
                        (pi.getObjectAt(0) as? ASN1OctetString)?.let { packageNames += it.octets.toString(Charsets.UTF_8) }
                    }
                }
            }
            val signatureDigests = mutableSetOf<String>()
            (seq.getObjectAt(1) as? ASN1Set)?.toArray()?.filterIsInstance<ASN1OctetString>()?.forEach {
                signatureDigests += it.octets.joinToString("") { b -> "%02x".format(b) }
            }
            return AttestationApplicationId(packageNames = packageNames, signatureDigests = signatureDigests)
        }
        return null
    }

    fun readExpectedReleaseCertSha256FromEnv(): Set<String> =
        IntegrityVerifier.parseExpectedReleaseCertSha256(System.getenv("EXPECTED_RELEASE_CERT_SHA256").orEmpty())

    private fun extractPatchLevel(authList: ASN1Sequence): Int? {
        for (item in authList) {
            val tagged = item as? ASN1TaggedObject ?: continue
            if (tagged.tagNo == 706) {
                val integer = tagged.baseObject as? ASN1Integer ?: continue
                return integer.value.toInt()
            }
        }
        return null
    }
}
