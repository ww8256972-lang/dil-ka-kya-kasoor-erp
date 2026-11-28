package com.example.security

import com.example.auth.Argon2CredentialHasher
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Adversarial defensive security tests for Argon2CredentialHasher.
 * Verifies:
 * 1. Valid password verification matches Argon2id RFC 9106 format.
 * 2. Wrong password fails closed.
 * 3. Empty password / null-ish hash fails closed.
 * 4. 0-byte tag bypass attempt fails closed.
 * 5. Altered salt / corrupted parameters fail closed.
 * 6. CharArray zeroization in finally blocks leaves no plaintext in memory.
 * 7. Legacy PBKDF2 Web/Mobile parity verification works with constant-time equality.
 */
class Argon2CredentialHasherSecurityTest {

    @Before
    fun setup() {
        Argon2CredentialHasher.clearCacheForTests()
    }

    @Test
    fun `valid password Argon2id hash generation and verification succeeds`() {
        val password = "SuperSecretAdminPassword#2026".toCharArray()
        val digest = Argon2CredentialHasher.hashPasswordArgon2id(password.copyOf())
        assertTrue("Digest must start with argon2id prefix", digest.encodedHash.startsWith("\$argon2id\$"))
        assertTrue("Salt must not be blank", digest.saltBase64.isNotBlank())

        val verifyChars = "SuperSecretAdminPassword#2026".toCharArray()
        val matched = Argon2CredentialHasher.verifyPasswordConstantTime(
            passwordChars = verifyChars,
            storedEncodedHash = digest.encodedHash
        )
        assertTrue("Valid password must verify successfully", matched)
    }

    @Test
    fun `wrong password fails closed`() {
        val password = "CorrectPassword123".toCharArray()
        val digest = Argon2CredentialHasher.hashPasswordArgon2id(password.copyOf())

        val wrongChars = "WrongPassword999".toCharArray()
        val matched = Argon2CredentialHasher.verifyPasswordConstantTime(
            passwordChars = wrongChars,
            storedEncodedHash = digest.encodedHash
        )
        assertFalse("Incorrect password must be rejected", matched)
    }

    @Test
    fun `empty password and blank or malformed hash fail closed`() {
        val emptyChars = CharArray(0)
        assertFalse("Empty password must fail closed",
            Argon2CredentialHasher.verifyPasswordConstantTime(emptyChars, "\$argon2id\$v=19\$m=4096,t=2,p=1\$AAAA\$BBBB"))

        val validChars = "ValidPassword".toCharArray()
        assertFalse("Blank hash must fail closed",
            Argon2CredentialHasher.verifyPasswordConstantTime(validChars, ""))

        assertFalse("Malformed hash must fail closed",
            Argon2CredentialHasher.verifyPasswordConstantTime("Pass123".toCharArray(), "not_a_valid_hash"))

        assertFalse("Truncated argon2 hash must fail closed",
            Argon2CredentialHasher.verifyPasswordConstantTime("Pass123".toCharArray(), "\$argon2id\$v=19\$m=4096"))
    }

    @Test
    fun `zero-byte tag forged hash bypass attempt fails closed`() {
        // Attack: Attacker crafts an Argon2 hash where the tag is empty string (0 bytes decoded).
        // If the implementation allocates ByteArray(expectedHashBytes.size = 0), candidate is also 0 bytes,
        // and MessageDigest.isEqual(0 bytes, 0 bytes) would pass without strict length checks!
        val saltB64 = "YWJjZGVmZ2hpamtsbW5vcA" // valid 16-byte base64
        val forgedEmptyTagHash = "\$argon2id\$v=19\$m=4096,t=2,p=1\$$saltB64\$"

        val bypassAttempt = Argon2CredentialHasher.verifyPasswordConstantTime(
            passwordChars = "AnyPasswordAttemptsToBypass".toCharArray(),
            storedEncodedHash = forgedEmptyTagHash
        )
        assertFalse("Forged 0-byte tag hash MUST fail closed", bypassAttempt)

        // Sub-16 byte tag (too short)
        val shortTagHash = "\$argon2id\$v=19\$m=4096,t=2,p=1\$$saltB64\$AQIDBA"
        assertFalse("Short tag hash MUST fail closed",
            Argon2CredentialHasher.verifyPasswordConstantTime("AnyPassword".toCharArray(), shortTagHash))
    }

    @Test
    fun `altered salt in Argon2 hash fails closed`() {
        val password = "IntegrityCheckPassword".toCharArray()
        val digest = Argon2CredentialHasher.hashPasswordArgon2id(password.copyOf())

        // Mutate the salt portion of the stored hash
        val parts = digest.encodedHash.split('$').toMutableList()
        parts[4] = "AQIDBAUGBwgJCgsMDQ4PEA" // altered salt
        val tamperedHash = parts.joinToString("$")

        val matched = Argon2CredentialHasher.verifyPasswordConstantTime(
            passwordChars = "IntegrityCheckPassword".toCharArray(),
            storedEncodedHash = tamperedHash
        )
        assertFalse("Altered salt must cause verification failure", matched)
    }

    @Test
    fun `char array zeroization scrubs password characters from memory in finally block`() {
        val sensitiveChars = "TopSecretCharsToZeroize".toCharArray()
        val copyToZeroize = sensitiveChars.copyOf()

        // Pass to hashPasswordArgon2id
        Argon2CredentialHasher.hashPasswordArgon2id(copyToZeroize)
        assertTrue("passwordChars must be zeroized after hashPasswordArgon2id",
            copyToZeroize.all { it == '\u0000' })

        // Pass to verifyPasswordConstantTime
        val verifyCopy = sensitiveChars.copyOf()
        val digest = Argon2CredentialHasher.hashPasswordArgon2id(sensitiveChars.copyOf())
        Argon2CredentialHasher.verifyPasswordConstantTime(verifyCopy, digest.encodedHash)
        assertTrue("passwordChars must be zeroized after verifyPasswordConstantTime",
            verifyCopy.all { it == '\u0000' })
    }

    @Test
    fun `PBKDF2 web parity verification works and rejects wrong credentials`() {
        val password = "WebParityTestPassword123".toCharArray()
        val pbkdf2Digest = Argon2CredentialHasher.hashPasswordPbkdf2WebParity(password.copyOf())

        assertTrue("PBKDF2 hash hex must be 64 chars (256-bit)", pbkdf2Digest.hashHex.length == 64)
        assertTrue("PBKDF2 salt hex must be at least 32 chars", pbkdf2Digest.saltHex.length >= 32)

        // Verify correct password
        val correctVerify = Argon2CredentialHasher.verifyPasswordConstantTime(
            passwordChars = "WebParityTestPassword123".toCharArray(),
            storedEncodedHash = pbkdf2Digest.hashHex,
            legacySaltHex = pbkdf2Digest.saltHex
        )
        assertTrue("Valid password with PBKDF2 must verify", correctVerify)

        // Verify wrong password
        val wrongVerify = Argon2CredentialHasher.verifyPasswordConstantTime(
            passwordChars = "WrongPassword456".toCharArray(),
            storedEncodedHash = pbkdf2Digest.hashHex,
            legacySaltHex = pbkdf2Digest.saltHex
        )
        assertFalse("Wrong password with PBKDF2 must fail", wrongVerify)
    }
}
