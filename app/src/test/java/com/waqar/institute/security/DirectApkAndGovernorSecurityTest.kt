package com.waqar.institute.security

import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import math_brahmastra_native.ZkpSchnorrAuth
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import quantum_physical_shield.UltrasonicSonarLiveness
import security_brahmastra.PowChallenge
import java.security.SecureRandom

/**
 * Phase-6 Direct-APK + Zero-Hang + replay adversarial tests. Ready for GitHub Actions CI.
 * NOT run on Termux (`:app:testDebugUnitTest` is CI-only on 3.5GB mobile RAM).
 * No dummy data, no fake signatures, no `return true` production stubs.
 */
class DirectApkAndGovernorSecurityTest {

    @JvmField @Rule val temp = TemporaryFolder()

    // ---------------- Part 2: Ed25519 SignedDirectApkUpdateVerifier ----------------

    @Test fun signedDirectApk_validAccepted_oneBitApkFlipRejected_oneBitSignatureFlipRejected_downgradeRejected() {
        val apkBytes = ByteArray(256) { it.toByte() } + "WCI official release apk".toByteArray(Charsets.UTF_8)
        val apkFile = temp.newFile("official.apk").apply { writeBytes(apkBytes) }

        val privateKey = Ed25519PrivateKeyParameters(SecureRandom())
        val publicKeyHex = privateKey.generatePublicKey().encoded.joinToString("") { "%02x".format(it) }

        val versionCode = 100L
        val versionName = "1.0.0"
        val minSdk = 24
        val apkSha = SignedDirectApkUpdateVerifier.sha256Hex(apkFile)
        val canonical = SignedDirectApkUpdateVerifier.canonicalPayload(versionCode, versionName, apkSha, minSdk)
        val signatureHex = signEd25519(privateKey, canonical)
        val manifest = SignedDirectApkUpdateVerifier.SignedApkUpdateManifest(
            versionCode = versionCode,
            versionName = versionName,
            apkSha256Hex = apkSha,
            minSdk = minSdk,
            signatureHex = signatureHex,
        )

        val accepted = SignedDirectApkUpdateVerifier.verifySignedApkUpdate(
            apkFile = apkFile,
            manifest = manifest,
            currentVersionCode = versionCode - 1L,
            pinnedPublicKeyHex = publicKeyHex,
        )
        assertTrue("valid Ed25519 signed APK must be accepted: $accepted", accepted is SignedDirectApkUpdateVerifier.UpdateVerificationResult.Accepted)

        // 1-bit modified APK -> SHA-256 mismatch + Ed25519 invalid -> Rejected
        val mutated = apkBytes.copyOf()
        mutated[0] = (mutated[0].toInt() xor 0x01).toByte()
        apkFile.writeBytes(mutated)
        val mutatedResult = SignedDirectApkUpdateVerifier.verifySignedApkUpdate(
            apkFile = apkFile,
            manifest = manifest,
            currentVersionCode = versionCode - 1L,
            pinnedPublicKeyHex = publicKeyHex,
        )
        assertTrue("1-bit APK mutation must reject", mutatedResult is SignedDirectApkUpdateVerifier.UpdateVerificationResult.Rejected)

        // restore original; 1-bit flipped signature -> Rejected
        apkFile.writeBytes(apkBytes)
        val flippedSig = flipFirstHexNibble(signatureHex)
        val flippedResult = SignedDirectApkUpdateVerifier.verifySignedApkUpdate(
            apkFile = apkFile,
            manifest = manifest.copy(signatureHex = flippedSig),
            currentVersionCode = versionCode - 1L,
            pinnedPublicKeyHex = publicKeyHex,
        )
        assertTrue("1-bit flipped Ed25519 signature must reject", flippedResult is SignedDirectApkUpdateVerifier.UpdateVerificationResult.Rejected)

        // downgrade attempt -> Rejected (newVersionCode must be > currentVersionCode)
        val downgrade = SignedDirectApkUpdateVerifier.verifySignedApkUpdate(
            apkFile = apkFile,
            manifest = manifest,
            currentVersionCode = versionCode,
            pinnedPublicKeyHex = publicKeyHex,
        )
        assertTrue("downgrade/equal versionCode must reject", downgrade is SignedDirectApkUpdateVerifier.UpdateVerificationResult.Rejected)

        // missing pinned key -> fail closed
        val noKey = SignedDirectApkUpdateVerifier.verifySignedApkUpdate(
            apkFile = apkFile,
            manifest = manifest,
            currentVersionCode = versionCode - 1L,
            pinnedPublicKeyHex = "",
        )
        assertTrue("missing pinned public key must reject", noKey is SignedDirectApkUpdateVerifier.UpdateVerificationResult.Rejected)
    }

    // ---------------- Part 4: PowChallenge + ZkpSchnorrAuth replay ----------------

    @Test fun powChallenge_replayedSolvedNonceRejected() {
        PowChallenge.resetReplayCacheForTests()
        val solution = PowChallenge.solvePoWChallenge(nonce = "phase6-pow-nonce", difficulty = 1, maxIterations = 1_000_000L)
        val header = solution.toHeaderValue()
        assertTrue(PowChallenge.verifyPoWHeader(header, expectedNonce = "phase6-pow-nonce", minDifficulty = 1, rejectReplay = true))
        assertFalse("second verification with replayed PoW nonce/header rejected", PowChallenge.verifyPoWHeader(header, expectedNonce = "phase6-pow-nonce", minDifficulty = 1, rejectReplay = true))
        PowChallenge.resetReplayCacheForTests()
    }

    @Test fun zkpSchnorr_replayedChallengeRejected() {
        ZkpSchnorrAuth.resetReplayCacheForTests()
        val scalar = ZkpSchnorrAuth.deriveSecretScalar("phase6-secret")
        val proof = ZkpSchnorrAuth.generateProof(scalar, "phase6-challenge-nonce")
        val first = ZkpSchnorrAuth.verifyProof(
            publicKeyHex = proof.publicKeyYHex,
            commitmentHex = proof.commitmentTHex,
            responseHex = proof.responseSHex,
            challengeNonce = proof.challengeNonce,
            rejectReplay = true,
        )
        assertTrue(first)
        val replay = ZkpSchnorrAuth.verifyProof(
            publicKeyHex = proof.publicKeyYHex,
            commitmentHex = proof.commitmentTHex,
            responseHex = proof.responseSHex,
            challengeNonce = proof.challengeNonce,
            rejectReplay = true,
        )
        assertFalse("second verification with replayed Schnorr challenge rejected", replay)
        ZkpSchnorrAuth.resetReplayCacheForTests()
    }

    // ---------------- Part 4: UltrasonicSonarLiveness no-ANR ----------------

    @Test fun ultrasonicSonar_mainThreadImmediatelyDefersToCameraLiveness() {
        // Unit-test main/no-looper environment must not call blocking AudioRecord.read on UI.
        val outcome = UltrasonicSonarLiveness.evaluateHardwareSonarOutcome(null)
        assertEquals(UltrasonicSonarLiveness.StructuredLivenessOutcome.DEFERRED_TO_CAMERA_LIVENESS, outcome)
    }

    // ---------------- Part 3: ZeroHangSecurityGovernor ----------------

    @Test fun zeroHangSecurityGovernor_boundedParallelismAndTimeout() = runBlocking {
        assertEquals(2, ZeroHangSecurityGovernor.SECURITY_PARALLELISM_LIMIT)
        assertEquals(2, ZeroHangSecurityGovernor.securityParallelismLimit())
        assertEquals(2_000L, ZeroHangSecurityGovernor.TIER1_DEFER_MS)
        assertEquals(50L, ZeroHangSecurityGovernor.TIER0_COLD_START_BUDGET_MS)

        // Hanging Tier2-style check times out cleanly, doesn't block Tier0/1, doesn't crash.
        val hanging = ZeroHangSecurityGovernor.runBoundedSecurityCheck(timeoutMs = 50L) {
            delay(10_000L)
            true
        }
        assertNull("hanging check times out cleanly", hanging)

        // Fail-closed inside check returns null, never fabricated true.
        val failed = ZeroHangSecurityGovernor.runBoundedSecurityCheck(timeoutMs = 500L) {
            throw IllegalStateException("sensor failure")
        }
        assertNull(failed)

        val ok = ZeroHangSecurityGovernor.runBoundedSecurityCheck(timeoutMs = 500L) { true }
        assertEquals(true, ok)
    }

    private fun signEd25519(privateKey: Ed25519PrivateKeyParameters, canonical: String): String {
        val signer = Ed25519Signer()
        signer.init(true, privateKey)
        val msg = canonical.toByteArray(Charsets.UTF_8)
        signer.update(msg, 0, msg.size)
        return signer.generateSignature().joinToString("") { "%02x".format(it) }
    }

    private fun flipFirstHexNibble(hex: String): String {
        require(hex.isNotEmpty())
        val first = hex[0]
        val replacement = if (first == '0') '1' else '0'
        return replacement + hex.substring(1)
    }
}
