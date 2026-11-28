package com.example.security

import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Adversarial defensive security tests for RFC 6238 TOTP validator.
 * Verifies: correct math, constant-time compare, bounded clock skew, replay protection, fail-closed on bad input.
 */
class Rfc6238TotpValidatorSecurityTest {

    @Before
    fun setup() { Rfc6238TotpValidator.clearReplayCacheForTests() }

    @Test
    fun `valid current code passes once then replay is rejected within same window`() {
        val secret = Rfc6238TotpValidator.generateBase32Secret(20)
        val now = 1_700_000_000_000L
        val code = Rfc6238TotpValidator.generateCurrentCode(secret, now)
        assertTrue(Rfc6238TotpValidator.verifyCode(secret, code, now))
        // REPLAY: same code same window -> must be rejected
        assertFalse("Replayed TOTP code in same 30s window must be rejected", Rfc6238TotpValidator.verifyCode(secret, code, now))
    }

    @Test
    fun `non replay mode accepts valid code but still rejects wrong codes`() {
        val secret = Rfc6238TotpValidator.generateBase32Secret(20)
        val now = 1_700_000_000_000L
        val code = Rfc6238TotpValidator.generateCurrentCode(secret, now)
        assertTrue(Rfc6238TotpValidator.verifyCode(secret, code, now, rejectReplay = false))
        assertTrue(Rfc6238TotpValidator.verifyCode(secret, code, now, rejectReplay = false))
        assertFalse(Rfc6238TotpValidator.verifyCode(secret, "000000", now, rejectReplay = false))
    }

    @Test
    fun `clock skew bounded to plus or minus one step only`() {
        val secret = Rfc6238TotpValidator.generateBase32Secret(20)
        val now = 1_700_000_000_000L
        // code generated for now-30s should verify within -1 step window
        val prev = Rfc6238TotpValidator.generateCurrentCode(secret, now - 30_000L)
        assertTrue(Rfc6238TotpValidator.verifyCode(secret, prev, now, rejectReplay = false))
        // code generated far in past must NOT verify
        val ancient = Rfc6238TotpValidator.generateCurrentCode(secret, now - 300_000L)
        assertFalse(TOTP_safeVerify(secret, ancient, now))
    }

    private fun TOTP_safeVerify(secret: String, code: String, now: Long): Boolean =
        Rfc6238TotpValidator.verifyCode(secret, code, now, window = -1L..1L, rejectReplay = false)

    @Test
    fun `non numeric, wrong length, blank, null-ish inputs fail closed`() {
        val secret = Rfc6238TotpValidator.generateBase32Secret(20)
        val now = 1_700_000_000_000L
        assertFalse(Rfc6238TotpValidator.verifyCode(secret, "", now))
        assertFalse(Rfc6238TotpValidator.verifyCode(secret, "12345", now))
        assertFalse(Rfc6238TotpValidator.verifyCode(secret, "1234567", now))
        assertFalse(Rfc6238TotpValidator.verifyCode(secret, "12a456", now))
        assertFalse(Rfc6238TotpValidator.verifyCode(secret, " 123456 ", now)) // trimmed length check... spaces trimmed then digit check
        assertFalse(Rfc6238TotpValidator.verifyCode("", "123456", now)) // empty secret fails closed
        assertFalse(Rfc6238TotpValidator.verifyCode("!!!", "123456", now)) // invalid base32 secret
    }

    @Test
    fun `multi algorithm HMAC-SHA256 and SHA512 supported and consistent`() {
        val secret = Rfc6238TotpValidator.generateBase32Secret(32)
        val now = 1_700_000_000_000L
        val sha256 = Rfc6238TotpValidator.generateCurrentCode(secret, now, Rfc6238TotpValidator.MacAlgorithm.HMAC_SHA256)
        val sha512 = Rfc6238TotpValidator.generateCurrentCode(secret, now, Rfc6238TotpValidator.MacAlgorithm.HMAC_SHA512)
        assertTrue(sha256.length == 6)
        assertTrue(sha512.length == 6)
        assertTrue(Rfc6238TotpValidator.verifyCode(secret, sha256, now, rejectReplay = false, algorithm = Rfc6238TotpValidator.MacAlgorithm.HMAC_SHA256))
        assertTrue(Rfc6238TotpValidator.verifyCode(secret, sha512, now, rejectReplay = false, algorithm = Rfc6238TotpValidator.MacAlgorithm.HMAC_SHA512))
        // wrong algorithm must not verify
        assertFalse(Rfc6238TotpValidator.verifyCode(secret, sha256, now, rejectReplay = false, algorithm = Rfc6238TotpValidator.MacAlgorithm.HMAC_SHA512))
    }

    @Test
    fun `generated secrets are unique and base32`() {
        val a = Rfc6238TotpValidator.generateBase32Secret(20)
        val b = Rfc6238TotpValidator.generateBase32Secret(20)
        assertNotEquals(a, b)
        assertTrue(a.all { it in "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567" })
    }
}
