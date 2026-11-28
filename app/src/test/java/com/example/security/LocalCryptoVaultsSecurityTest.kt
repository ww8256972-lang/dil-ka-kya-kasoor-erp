package com.example.security

import com.waqar.institute.security.Ed25519DocumentSigner
import com.waqar.institute.security.InstituteEncryptedBackupManager
import com.waqar.institute.security.MemoryScrubberManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.SecureRandom
import java.util.Arrays

/**
 * Adversarial defensive security tests for local crypto vaults:
 * 1. InstituteEncryptedBackupManager (.wci container with PBKDF2-HMAC-SHA256 >= 210,000 iterations + AES-256-GCM).
 *    - Tampered ciphertext (1-bit flip) -> MUST throw AEAD tag mismatch / SecurityException.
 *    - Altered IV / wrong magic header -> MUST fail closed.
 *    - Wrong passphrase -> MUST fail closed.
 * 2. Ed25519DocumentSigner (asymmetric document signing for certificates, admit cards, UPI receipts).
 *    - Valid signing and verification roundtrip.
 *    - Tampered canonical payload (1-char change) -> MUST fail verification.
 *    - 1-bit flipped signature -> MUST fail verification.
 *    - Malformed signature (wrong length) -> MUST fail verification.
 * 3. MemoryScrubberManager.
 *    - Multi-pass overwrite zeroes out sensitive CharArray and ByteArray.
 *    - Obfuscate/deobfuscate roundtrip.
 */
class LocalCryptoVaultsSecurityTest {

    // =========================================================================
    // 1. InstituteEncryptedBackupManager (.wci AES-256-GCM + PBKDF2 >= 210,000)
    // =========================================================================

    @Test
    fun `encrypted backup encrypt and decrypt roundtrip succeeds with 210k iterations`() {
        val sampleJson = """{"institute":"Waqar Computer Institute","studentsCount":150,"version":2}"""
        val passphrase = "SecureInstituteBackupPass#2026"

        val encrypted = InstituteEncryptedBackupManager.encryptFullBackupPayload(sampleJson, passphrase)
        assertTrue("Encrypted payload must have valid length", encrypted.size > 50)

        val decrypted = InstituteEncryptedBackupManager.decryptFullBackupPayload(encrypted, passphrase)
        assertEquals("Decrypted JSON must match original", sampleJson, decrypted)
    }

    @Test
    fun `tampered ciphertext in backup file throws authentication failure`() {
        val sampleJson = """{"secretKey":"vault_master_key_data"}"""
        val passphrase = "CorrectPassphrase123"

        val encrypted = InstituteEncryptedBackupManager.encryptFullBackupPayload(sampleJson, passphrase)

        // Attack: Flip 1 bit in the ciphertext / GCM auth tag portion (last byte)
        val tampered = encrypted.copyOf()
        tampered[tampered.size - 1] = (tampered[tampered.size - 1].toInt() xor 0x01).toByte()

        assertThrows(SecurityException::class.java) {
            InstituteEncryptedBackupManager.decryptFullBackupPayload(tampered, passphrase)
        }
    }

    @Test
    fun `tampered IV in backup file throws authentication failure`() {
        val sampleJson = """{"records":["record1","record2"]}"""
        val passphrase = "CorrectPassphrase123"

        val encrypted = InstituteEncryptedBackupManager.encryptFullBackupPayload(sampleJson, passphrase)

        // Magic = 10 bytes ("WCI_ENC_V1"), Salt = 16 bytes, IV = 12 bytes
        // Tamper a byte in the IV field (index 27)
        val tampered = encrypted.copyOf()
        tampered[27] = (tampered[27].toInt() xor 0xFF).toByte()

        assertThrows(SecurityException::class.java) {
            InstituteEncryptedBackupManager.decryptFullBackupPayload(tampered, passphrase)
        }
    }

    @Test
    fun `wrong passphrase on backup file throws authentication failure`() {
        val sampleJson = """{"critical":"data"}"""
        val encrypted = InstituteEncryptedBackupManager.encryptFullBackupPayload(sampleJson, "RightPassphrase123")

        assertThrows(SecurityException::class.java) {
            InstituteEncryptedBackupManager.decryptFullBackupPayload(encrypted, "WrongPassphrase999")
        }
    }

    @Test
    fun `corrupt magic header in backup file throws IllegalArgumentException`() {
        val sampleJson = """{"test":true}"""
        val encrypted = InstituteEncryptedBackupManager.encryptFullBackupPayload(sampleJson, "Passphrase123")

        // Corrupt first byte of magic header ("W" -> "X")
        val corruptedMagic = encrypted.copyOf()
        corruptedMagic[0] = 'X'.code.toByte()

        assertThrows(IllegalArgumentException::class.java) {
            InstituteEncryptedBackupManager.decryptFullBackupPayload(corruptedMagic, "Passphrase123")
        }
    }

    // =========================================================================
    // 2. Ed25519DocumentSigner (Asymmetric Digital Signatures)
    // =========================================================================

    @Test
    fun `Ed25519 document signature and verification roundtrip succeeds`() {
        val masterSeed = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val canonicalPayload = "CERT:2026:WCI-STU-001:DCA_HONOURS:GRADE_A_PLUS:ISSUED_2026-11-27"

        val signatureHex = Ed25519DocumentSigner.signDocumentCanonicalPayload(canonicalPayload, masterSeed)
        assertEquals("Ed25519 signature hex must be exactly 128 characters (64 bytes)", 128, signatureHex.length)

        val verified = Ed25519DocumentSigner.verifyDocumentSignature(canonicalPayload, signatureHex, masterSeed)
        assertTrue("Valid signature over canonical payload must verify", verified)
    }

    @Test
    fun `tampered document payload fails Ed25519 verification`() {
        val masterSeed = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val canonicalPayload = "CERT:2026:WCI-STU-001:DCA_HONOURS:GRADE_A:ISSUED_2026-11-27"

        val signatureHex = Ed25519DocumentSigner.signDocumentCanonicalPayload(canonicalPayload, masterSeed)

        // Attack: Altering "GRADE_A" -> "GRADE_O" in payload
        val forgedPayload = "CERT:2026:WCI-STU-001:DCA_HONOURS:GRADE_O:ISSUED_2026-11-27"
        val verified = Ed25519DocumentSigner.verifyDocumentSignature(forgedPayload, signatureHex, masterSeed)
        assertFalse("Tampered document payload must fail Ed25519 verification", verified)
    }

    @Test
    fun `one-bit flipped signature fails Ed25519 verification`() {
        val masterSeed = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val payload = "UPI_RECEIPT:TXN_99887766:AMOUNT_5000:STATUS_SUCCESS"

        val sigHex = Ed25519DocumentSigner.signDocumentCanonicalPayload(payload, masterSeed)

        // Mutate last character of signature hex
        val tamperedSig = sigHex.dropLast(1) + if (sigHex.endsWith("0")) "1" else "0"
        val verified = Ed25519DocumentSigner.verifyDocumentSignature(payload, tamperedSig, masterSeed)
        assertFalse("1-bit flipped signature must fail verification", verified)
    }

    @Test
    fun `malformed signature length or invalid hex fails Ed25519 verification`() {
        val masterSeed = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val payload = "TEST_PAYLOAD"

        assertFalse("Short signature must fail",
            Ed25519DocumentSigner.verifyDocumentSignature(payload, "abcdef123456", masterSeed))

        assertFalse("Empty signature must fail",
            Ed25519DocumentSigner.verifyDocumentSignature(payload, "", masterSeed))

        assertFalse("Non-hex characters in signature must fail",
            Ed25519DocumentSigner.verifyDocumentSignature(payload, "Z".repeat(128), masterSeed))
    }

    // =========================================================================
    // 3. MemoryScrubberManager
    // =========================================================================

    @Test
    fun `MemoryScrubber zeroizes ByteArray and CharArray buffers`() {
        val sensitiveChars = "AdminSecretPin#9988".toCharArray()
        MemoryScrubberManager.scrubCharArray(sensitiveChars)
        assertTrue("CharArray must be zeroized to null characters",
            sensitiveChars.all { it == '\u0000' })

        val sensitiveBytes = "AES_KEY_BYTES_SENSITIVE".toByteArray()
        MemoryScrubberManager.scrubByteArray(sensitiveBytes)
        assertTrue("ByteArray must be zeroized to 0x00",
            sensitiveBytes.all { it == 0.toByte() })
    }

    @Test
    fun `MemoryScrubber obfuscate and deobfuscate roundtrip works`() {
        val secret = "TemporaryTransientToken_2026"
        val obfuscated = MemoryScrubberManager.obfuscateToByteArray(secret)

        // Obfuscated bytes must NOT match plaintext
        assertFalse("Obfuscated bytes must not equal plaintext directly",
            Arrays.equals(obfuscated, secret.toByteArray()))

        val recoveredChars = MemoryScrubberManager.deobfuscateToCharArray(obfuscated)
        try {
            assertEquals("Deobfuscated chars must equal original plaintext",
                secret, String(recoveredChars))
        } finally {
            MemoryScrubberManager.scrubCharArray(recoveredChars)
        }
    }
}
