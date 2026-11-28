package com.example.security

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Adversarial defensive security tests for SessionFingerprintManager & BoundSessionEnvelope.
 * Verifies:
 * 1. Forged / tampered session envelope & role-escalation attempt (student -> admin) MUST fail closed.
 * 2. Replayed session nonce MUST be rejected.
 * 3. Expired token / future clock skew MUST fail closed.
 * 4. Revoked session MUST be denied.
 * 5. Device fingerprint mismatch MUST fail closed.
 */
@RunWith(RobolectricTestRunner::class)
@Config(manifest = Config.NONE)
class BoundSessionEnvelopeSecurityTest {

    private lateinit var context: Context

    @Before
    fun setup() {
        context = ApplicationProvider.getApplicationContext()
        SessionFingerprintManager.clearReplayCacheForTests()
    }

    @Test
    fun `valid session envelope verifies successfully on same device and role`() {
        val envelope = SessionFingerprintManager.issueBoundSessionEnvelope(
            context = context,
            uid = "user_123",
            username = "student_rahul",
            roleKey = "student",
            linkedEntityId = "STU_1001"
        )
        val verified = SessionFingerprintManager.verifySessionEnvelope(
            context = context,
            envelope = envelope,
            expectedRoleKey = "student"
        )
        assertTrue("Valid envelope must verify successfully", verified)
    }

    @Test
    fun `role escalation attempt from student to admin fails closed`() {
        val envelope = SessionFingerprintManager.issueBoundSessionEnvelope(
            context = context,
            uid = "user_attacker",
            username = "student_bad",
            roleKey = "student",
            linkedEntityId = "STU_9999"
        )

        // Attempt 1: Expecting admin access with a student-signed envelope
        val verifiedAdmin = SessionFingerprintManager.verifySessionEnvelope(
            context = context,
            envelope = envelope,
            expectedRoleKey = "admin"
        )
        assertFalse("Role escalation from student to admin must be blocked", verifiedAdmin)

        // Attempt 2: Tampering the envelope payload role claim directly
        val escalatedEnvelope = envelope.copy(roleKey = "admin")
        val verifiedEscalated = SessionFingerprintManager.verifySessionEnvelope(
            context = context,
            envelope = escalatedEnvelope,
            expectedRoleKey = "admin"
        )
        assertFalse("Tampered roleKey in envelope must cause HMAC verification failure", verifiedEscalated)
    }

    @Test
    fun `tampered payload fields cause HMAC verification failure`() {
        val envelope = SessionFingerprintManager.issueBoundSessionEnvelope(
            context = context,
            uid = "user_original",
            username = "student_original",
            roleKey = "student",
            linkedEntityId = "STU_1001"
        )

        // Tamper uid
        assertFalse("Tampered uid must fail closed",
            SessionFingerprintManager.verifySessionEnvelope(context, envelope.copy(uid = "user_admin"), "student"))

        // Tamper username
        assertFalse("Tampered username must fail closed",
            SessionFingerprintManager.verifySessionEnvelope(context, envelope.copy(username = "admin"), "student"))

        // Tamper deviceFingerprintHash
        assertFalse("Tampered device fingerprint must fail closed",
            SessionFingerprintManager.verifySessionEnvelope(context, envelope.copy(deviceFingerprintHash = "forged_device_fp"), "student"))

        // Tamper HMAC seal (1-bit flipped)
        val tamperedSeal = envelope.hmacSeal.dropLast(1) + if (envelope.hmacSeal.endsWith("a")) "b" else "a"
        assertFalse("Altered HMAC seal must fail closed",
            SessionFingerprintManager.verifySessionEnvelope(context, envelope.copy(hmacSeal = tamperedSeal), "student"))
    }

    @Test
    fun `replayed session nonce is rejected on second presentation`() {
        val envelope = SessionFingerprintManager.issueBoundSessionEnvelope(
            context = context,
            uid = "user_456",
            username = "teacher_fatima",
            roleKey = "teacher",
            linkedEntityId = "FAC_2001"
        )

        // First presentation: accepted
        val firstAttempt = SessionFingerprintManager.verifySessionEnvelope(
            context = context,
            envelope = envelope,
            expectedRoleKey = "teacher",
            rejectReplay = true
        )
        assertTrue("First presentation with fresh nonce must succeed", firstAttempt)

        // Replay attempt with same nonce: MUST be rejected
        val replayAttempt = SessionFingerprintManager.verifySessionEnvelope(
            context = context,
            envelope = envelope,
            expectedRoleKey = "teacher",
            rejectReplay = true
        )
        assertFalse("Replayed session envelope nonce must be rejected", replayAttempt)
    }

    @Test
    fun `expired session envelope fails closed`() {
        val now = System.currentTimeMillis()
        val envelope = SessionFingerprintManager.issueBoundSessionEnvelope(
            context = context,
            uid = "user_789",
            username = "parent_ahmed",
            roleKey = "parent",
            linkedEntityId = "PAR_3001",
            ttlMs = 1_000L // 1 second TTL
        )

        // Present after expiration (now + 5 seconds)
        val expiredAttempt = SessionFingerprintManager.verifySessionEnvelope(
            context = context,
            envelope = envelope,
            expectedRoleKey = "parent",
            nowEpochMs = now + 5_000L
        )
        assertFalse("Expired session envelope must fail closed", expiredAttempt)
    }

    @Test
    fun `revoked session envelope fails closed`() {
        val envelope = SessionFingerprintManager.issueBoundSessionEnvelope(
            context = context,
            uid = "user_revoked_1",
            username = "student_revoked",
            roleKey = "student",
            linkedEntityId = "STU_8888"
        )

        // Revoke the session by nonce
        SessionFingerprintManager.revokeSession(envelope.nonce)

        val check = SessionFingerprintManager.verifySessionEnvelope(
            context = context,
            envelope = envelope,
            expectedRoleKey = "student"
        )
        assertFalse("Revoked session envelope must fail closed", check)
    }
}
