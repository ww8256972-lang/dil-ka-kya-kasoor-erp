package com.waqar.institute.security

import android.content.Context
import android.content.pm.PackageManager
import android.content.pm.Signature
import android.os.Build
import com.example.BuildConfig
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import java.io.File
import java.io.FileInputStream
import java.io.InputStream
import java.security.MessageDigest

/**
 * Direct Release APK sideloading ONLY. No Google Play Store requirement.
 *
 * Verifies a signed update manifest for:
 * `WCI_APK_UPDATE_V1|versionCode|versionName|apkSha256Hex|minSdk`
 * using a pinned OFFICIAL Ed25519 PUBLIC key ([BuildConfig.ED25519_UPDATE_PUBLIC_KEY_HEX]).
 *
 * - Real BouncyCastle Ed25519 verification (no stub, no private key in app).
 * - Streaming SHA-256 over APK `File`/`InputStream`, 64 KiB buffer, zero OOM on large APKs.
 * - Strict anti-downgrade: `newVersionCode > currentVersionCode`.
 * - Fail closed on SHA-256 mismatch, 1-bit APK mutation, 1-bit signature flip, missing signature,
 *   malformed key/signature, downgrade, or missing pinned key.
 */
object SignedDirectApkUpdateVerifier {

    const val MANIFEST_PREFIX = "WCI_APK_UPDATE_V1"
    private const val STREAM_BUFFER_BYTES = 64 * 1024
    private const val ED25519_PUBLIC_KEY_BYTES = 32
    private const val ED25519_SIGNATURE_BYTES = 64

    data class SignedApkUpdateManifest(
        val versionCode: Long,
        val versionName: String,
        val apkSha256Hex: String,
        val minSdk: Int,
        /** 64-byte Ed25519 signature as 128 lowercase/uppercase hex chars. */
        val signatureHex: String,
    )

    sealed class UpdateVerificationResult {
        data class Accepted(
            val apkSha256Hex: String,
            val versionCode: Long,
        ) : UpdateVerificationResult()

        data class Rejected(val reason: String) : UpdateVerificationResult()
    }

    fun canonicalPayload(manifest: SignedApkUpdateManifest): String =
        canonicalPayload(
            versionCode = manifest.versionCode,
            versionName = manifest.versionName,
            apkSha256Hex = manifest.apkSha256Hex,
            minSdk = manifest.minSdk,
        )

    fun canonicalPayload(
        versionCode: Long,
        versionName: String,
        apkSha256Hex: String,
        minSdk: Int,
    ): String {
        val sha = apkSha256Hex.trim().lowercase()
        return "$MANIFEST_PREFIX|$versionCode|$versionName|$sha|$minSdk"
    }

    /** Streaming SHA-256 hex (lowercase) over a file. 64 KiB buffer; never loads whole APK. */
    fun sha256Hex(apkFile: File): String {
        FileInputStream(apkFile).use { return sha256Hex(it) }
    }

    /** Streaming SHA-256 hex (lowercase) over an InputStream. 64 KiB buffer. */
    fun sha256Hex(input: InputStream): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(STREAM_BUFFER_BYTES)
        while (true) {
            val read = input.read(buffer)
            if (read == -1) break
            if (read == 0) continue
            digest.update(buffer, 0, read)
        }
        return digest.digest().joinToString("") { "%02x".format(it) }
    }

    fun verifySignedApkUpdate(
        apkFile: File,
        manifest: SignedApkUpdateManifest,
        currentVersionCode: Long,
        pinnedPublicKeyHex: String = BuildConfig.ED25519_UPDATE_PUBLIC_KEY_HEX,
    ): UpdateVerificationResult {
        if (!apkFile.exists() || !apkFile.isFile) {
            return UpdateVerificationResult.Rejected("APK artifact missing: ${apkFile.name}")
        }
        return try {
            verifySignedApkUpdateInternal(
                apkFile = apkFile,
                manifest = manifest,
                currentVersionCode = currentVersionCode,
                pinnedPublicKeyHex = pinnedPublicKeyHex,
            )
        } catch (t: Throwable) {
            UpdateVerificationResult.Rejected("Verification failed closed: ${t.javaClass.simpleName}")
        }
    }

    fun verifySignedApkUpdate(
        apkInput: InputStream,
        manifest: SignedApkUpdateManifest,
        currentVersionCode: Long,
        pinnedPublicKeyHex: String = BuildConfig.ED25519_UPDATE_PUBLIC_KEY_HEX,
    ): UpdateVerificationResult = try {
        verifySignedApkUpdateInternal(
            apkInput = apkInput,
            manifest = manifest,
            currentVersionCode = currentVersionCode,
            pinnedPublicKeyHex = pinnedPublicKeyHex,
        )
    } catch (t: Throwable) {
        UpdateVerificationResult.Rejected("Verification failed closed: ${t.javaClass.simpleName}")
    }

    private fun verifySignedApkUpdateInternal(
        apkFile: File,
        manifest: SignedApkUpdateManifest,
        currentVersionCode: Long,
        pinnedPublicKeyHex: String,
    ): UpdateVerificationResult = verifySignedApkUpdateInternal(
        apkInput = FileInputStream(apkFile),
        manifest = manifest,
        currentVersionCode = currentVersionCode,
        pinnedPublicKeyHex = pinnedPublicKeyHex,
    )

    private fun verifySignedApkUpdateInternal(
        apkInput: InputStream,
        manifest: SignedApkUpdateManifest,
        currentVersionCode: Long,
        pinnedPublicKeyHex: String,
    ): UpdateVerificationResult {
        if (pinnedPublicKeyHex.isBlank()) return UpdateVerificationResult.Rejected("Pinned official Ed25519 public key not configured")
        if (manifest.signatureHex.isBlank()) return UpdateVerificationResult.Rejected("Missing Ed25519 update signature")
        if (manifest.versionName.isBlank()) return UpdateVerificationResult.Rejected("versionName must not be blank")
        if (manifest.versionCode <= currentVersionCode) {
            return UpdateVerificationResult.Rejected("Downgrade/equal versionCode rejected: newVersionCode must be > currentVersionCode")
        }

        val publicKey = parseHex32(pinnedPublicKeyHex)
            ?: return UpdateVerificationResult.Rejected("Malformed pinned Ed25519 public key")
        val signature = parseHex(manifest.signatureHex, ED25519_SIGNATURE_BYTES)
            ?: return UpdateVerificationResult.Rejected("Malformed Ed25519 signature")

        val declaredSha = manifest.apkSha256Hex.trim().lowercase()
        if (declaredSha.length != 64 || !declaredSha.all { it in '0'..'9' || it in 'a'..'f' }) {
            return UpdateVerificationResult.Rejected("Malformed APK SHA-256 in signed manifest")
        }

        val computedSha = apkInput.use { sha256Hex(it) }
        if (!MessageDigest.isEqual(
                computedSha.toByteArray(Charsets.UTF_8),
                declaredSha.toByteArray(Charsets.UTF_8),
            )
        ) {
            return UpdateVerificationResult.Rejected("APK SHA-256 mismatch (1-bit mutation or wrong artifact)")
        }

        val canonical = canonicalPayload(manifest).let { raw ->
            // Use computed SHA-256, not attacker-supplied text, in the verified canonical message.
            raw.replace(declaredSha, computedSha, ignoreCase = true)
        }

        val verifier = Ed25519Signer()
        verifier.init(false, Ed25519PublicKeyParameters(publicKey, 0))
        val msg = canonical.toByteArray(Charsets.UTF_8)
        verifier.update(msg, 0, msg.size)
        val ok = verifier.verifySignature(signature)
        if (!ok) return UpdateVerificationResult.Rejected("Ed25519 update signature invalid (1-bit flip or wrong key)")

        return UpdateVerificationResult.Accepted(apkSha256Hex = computedSha, versionCode = manifest.versionCode)
    }

    /** Verify installed app signing certificate SHA-256 against official allowlist. Fail closed. */
    fun isInstalledReleaseCertificateSha256Match(
        context: Context,
        expectedCertSha256: String = BuildConfig.EXPECTED_RELEASE_CERT_SHA256,
    ): Boolean {
        val allowlist = parseCertAllowlist(expectedCertSha256)
        if (allowlist.isEmpty()) return false
        val appCtx = context.applicationContext ?: context
        val pkg = appCtx.packageName
        if (pkg.isBlank()) return false

        val signatures = runCatching { installedSigningCertificates(appCtx, pkg) }.getOrDefault(emptyList())
        if (signatures.isEmpty()) return false
        val presented = signatures.map { sha256CertHex(it.toByteArray()) }.toSet()
        return presented.any { it in allowlist }
    }

    /** Alias retained for call sites using clearer naming. */
    fun isLocalReleaseCertificateSha256Match(
        context: Context,
        expectedCertSha256: String = BuildConfig.EXPECTED_RELEASE_CERT_SHA256,
    ): Boolean = isInstalledReleaseCertificateSha256Match(context, expectedCertSha256)

    fun parseCertAllowlist(raw: String): Set<String> =
        raw.split(Regex("[\\s,;]+"))
            .mapNotNull { normalizeCertSha256(it) }
            .toSet()

    fun normalizeCertSha256(raw: String?): String? {
        if (raw.isNullOrBlank()) return null
        val noColons = raw.trim().replace(":", "").lowercase()
        return noColons.takeIf { it.length == 64 && it.all { c -> c in '0'..'9' || c in 'a'..'f' } }
    }

    fun sha256CertHex(certBytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(certBytes).joinToString("") { "%02x".format(it) }

    private fun installedSigningCertificates(context: Context, packageName: String): List<Signature> {
        val pm = context.packageManager
        @Suppress("DEPRECATION")
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) PackageManager.GET_SIGNING_CERTIFICATES else PackageManager.GET_SIGNATURES
        @Suppress("DEPRECATION")
        val info = pm.getPackageInfo(packageName, flags) ?: return emptyList()
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val signingInfo = info.signingInfo ?: return emptyList()
            val sigs = if (signingInfo.hasMultipleSigners()) signingInfo.apkContentsSigners else signingInfo.signingCertificateHistory
            sigs?.toList() ?: emptyList()
        } else {
            @Suppress("DEPRECATION")
            info.signatures?.toList() ?: emptyList()
        }
    }

    private fun parseHex32(hex: String): ByteArray? = parseHex(hex, ED25519_PUBLIC_KEY_BYTES)

    private fun parseHex(hex: String, expectedBytes: Int): ByteArray? {
        val clean = hex.trim().removePrefix("0x").removePrefix("0X").lowercase()
        if (clean.length != expectedBytes * 2) return null
        if (!clean.all { it in '0'..'9' || it in 'a'..'f' }) return null
        return ByteArray(expectedBytes) { i -> clean.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
    }
}
