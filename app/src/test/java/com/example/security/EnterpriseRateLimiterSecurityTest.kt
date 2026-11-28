package com.example.security

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Adversarial defensive security tests for EnterpriseRateLimiter.
 * Verifies:
 * 1. Brute-force burst exceeding rate-limit threshold (5 attempts on LOGIN) triggers 5-minute lockout (HTTP 429).
 * 2. Monotonic clock tampering (rolling system clock back) does NOT bypass lockout.
 * 3. Lockout state persists across simulated process/app restart.
 * 4. Distinct identity keys and scopes maintain isolated bucket states.
 */
@RunWith(RobolectricTestRunner::class)
@Config(manifest = Config.NONE)
class EnterpriseRateLimiterSecurityTest {

    private lateinit var context: Context

    @Before
    fun setup() {
        context = ApplicationProvider.getApplicationContext()
        EnterpriseRateLimiter.resetAllForTests(context)
    }

    @Test
    fun `brute-force burst exceeding 5 attempts triggers HTTP 429 lockout`() {
        val target = "victim_admin"
        val baseTime = 1_700_000_000_000L

        // Attempts 1 to 5 within rolling 60-second window MUST be allowed
        for (i in 1..5) {
            val decision = EnterpriseRateLimiter.checkAndConsume(
                context = context,
                scope = EnterpriseRateLimiter.RateLimitScope.LOGIN,
                identityKey = target,
                nowEpochMs = baseTime + (i * 1000L)
            )
            assertTrue("Attempt $i of 5 must be allowed", decision.allowed)
            assertEquals("HTTP status must be 200", 200, decision.httpStatus)
            assertEquals(5 - i, decision.remainingInWindow)
        }

        // 6th attempt MUST be rejected with HTTP 429 and trigger a 5-minute (300s) lockout
        val blockedDecision = EnterpriseRateLimiter.checkAndConsume(
            context = context,
            scope = EnterpriseRateLimiter.RateLimitScope.LOGIN,
            identityKey = target,
            nowEpochMs = baseTime + 6_000L
        )
        assertFalse("6th attempt within window must be blocked", blockedDecision.allowed)
        assertEquals("HTTP status must be 429", 429, blockedDecision.httpStatus)
        assertEquals("Remaining in window must be 0", 0, blockedDecision.remainingInWindow)
        assertTrue("Retry-after must be >= 290 seconds", blockedDecision.retryAfterSeconds >= 290L)

        // Subsequent requests during lockout MUST be rejected
        val lockoutCheck = EnterpriseRateLimiter.checkAndConsume(
            context = context,
            scope = EnterpriseRateLimiter.RateLimitScope.LOGIN,
            identityKey = target,
            nowEpochMs = baseTime + 60_000L // 1 minute in, still inside 5-min block
        )
        assertFalse("Attempt during active 5-minute lockout must be blocked", lockoutCheck.allowed)
        assertEquals(429, lockoutCheck.httpStatus)
    }

    @Test
    fun `manipulated backward wall clock does not bypass rate limit lockout`() {
        val target = "tamper_target"
        val baseTime = 1_700_000_000_000L

        // Exhaust the 5 attempts
        for (i in 1..5) {
            EnterpriseRateLimiter.checkAndConsume(
                context = context,
                scope = EnterpriseRateLimiter.RateLimitScope.LOGIN,
                identityKey = target,
                nowEpochMs = baseTime + (i * 500L)
            )
        }

        // Trigger lockout
        val locked = EnterpriseRateLimiter.checkAndConsume(
            context = context,
            scope = EnterpriseRateLimiter.RateLimitScope.LOGIN,
            identityKey = target,
            nowEpochMs = baseTime + 3_000L
        )
        assertFalse("Must be locked out", locked.allowed)

        // Attack vector: Attacker rolls back device wall clock to 10 minutes before window start
        val tamperedPastTime = baseTime - 600_000L
        val bypassAttempt = EnterpriseRateLimiter.checkAndConsume(
            context = context,
            scope = EnterpriseRateLimiter.RateLimitScope.LOGIN,
            identityKey = target,
            nowEpochMs = tamperedPastTime
        )
        assertFalse("Rolling clock backward MUST NOT bypass active rate limit", bypassAttempt.allowed)
    }

    @Test
    fun `lockout state survives simulated app restart`() {
        val target = "restart_test_user"
        val baseTime = 1_700_000_000_000L

        // Trigger lockout
        for (i in 1..6) {
            EnterpriseRateLimiter.checkAndConsume(
                context = context,
                scope = EnterpriseRateLimiter.RateLimitScope.LOGIN,
                identityKey = target,
                nowEpochMs = baseTime + (i * 200L)
            )
        }

        // Simulate app kill / restart by wiping volatile memory cache
        EnterpriseRateLimiter.clearMemoryCacheSimulateRestart()

        // Request immediately after restart (persisted in EncryptedSharedPreferences)
        val postRestartDecision = EnterpriseRateLimiter.checkAndConsume(
            context = context,
            scope = EnterpriseRateLimiter.RateLimitScope.LOGIN,
            identityKey = target,
            nowEpochMs = baseTime + 2_000L
        )
        assertFalse("Lockout must persist across app restart", postRestartDecision.allowed)
        assertEquals(429, postRestartDecision.httpStatus)
    }

    @Test
    fun `rate limits are isolated per identity key and scope`() {
        val userA = "alice"
        val userB = "bob"
        val baseTime = 1_700_000_000_000L

        // Lock out User A
        for (i in 1..6) {
            EnterpriseRateLimiter.checkAndConsume(
                context = context,
                scope = EnterpriseRateLimiter.RateLimitScope.LOGIN,
                identityKey = userA,
                nowEpochMs = baseTime + (i * 100L)
            )
        }

        // User B must still be permitted
        val userBDecision = EnterpriseRateLimiter.checkAndConsume(
            context = context,
            scope = EnterpriseRateLimiter.RateLimitScope.LOGIN,
            identityKey = userB,
            nowEpochMs = baseTime + 1_000L
        )
        assertTrue("User B must not be affected by User A's lockout", userBDecision.allowed)

        // User A doing Password Reset scope must have independent bucket
        val userAReset = EnterpriseRateLimiter.checkAndConsume(
            context = context,
            scope = EnterpriseRateLimiter.RateLimitScope.PASSWORD_RESET,
            identityKey = userA,
            nowEpochMs = baseTime + 1_500L
        )
        assertTrue("Different scope for User A must have independent bucket", userAReset.allowed)
    }
}
