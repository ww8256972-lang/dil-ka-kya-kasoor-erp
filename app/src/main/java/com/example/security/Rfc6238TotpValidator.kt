package com.example.security

import org.lsposed.lsparanoid.Obfuscate
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.math.pow

/**
 * Standards-compliant RFC 6238 Time-Based One-Time Password (TOTP) Validator
 * using HMAC-SHA1 / HMAC-SHA256 / HMAC-SHA512, 30-second time steps, and a ±1 step drift window.
 *
 * Includes replay protection: a code accepted once cannot be reused within the same time window.
 */
@Obfuscate
object Rfc6238TotpValidator {
    private const val TIME_STEP_SECONDS = 30L
    private const val CODE_DIGITS = 6
    private const val BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

    /** Supported RFC 6238 MAC algorithms. */
    enum class MacAlgorithm(val macName: String) {
        HMAC_SHA1("HmacSHA1"),
        HMAC_SHA256("HmacSHA256"),
        HMAC_SHA512("HmacSHA512")
    }

    /** In-memory replay cache: (secretFingerprint|counter|code) -> acceptedAtEpochMs. */
    private val usedCodes = java.util.concurrent.ConcurrentHashMap<String, Long>()
    private const val REPLAY_TTL_MS = TIME_STEP_SECONDS * 1000L * 3L // cover drift window

    fun generateBase32Secret(byteLength: Int = 20): String {
        val randomBytes = ByteArray(byteLength).also { SecureRandom().nextBytes(it) }
        val output = StringBuilder()
        var buffer = 0
        var bitsLeft = 0
        for (b in randomBytes) {
            buffer = (buffer shl 8) or (b.toInt() and 0xFF)
            bitsLeft += 8
            while (bitsLeft >= 5) {
                val index = (buffer shr (bitsLeft - 5)) and 0x1F
                output.append(BASE32_ALPHABET[index])
                bitsLeft -= 5
            }
        }
        if (bitsLeft > 0) {
            val index = (buffer shl (5 - bitsLeft)) and 0x1F
            output.append(BASE32_ALPHABET[index])
        }
        return output.toString()
    }

    fun verifyCode(
        base32Secret: String,
        userCode: String,
        nowEpochMillis: Long = System.currentTimeMillis(),
        window: LongRange = -1L..1L,
        algorithm: MacAlgorithm = MacAlgorithm.HMAC_SHA1,
        rejectReplay: Boolean = true
    ): Boolean {
        val cleanCode = userCode.trim()
        if (cleanCode.length != CODE_DIGITS || !cleanCode.all { it.isDigit() }) return false
        val secretBytes = decodeBase32(base32Secret)
        if (secretBytes.isEmpty()) return false

        val currentCounter = (nowEpochMillis / 1000L) / TIME_STEP_SECONDS
        val userCodeBytes = cleanCode.toByteArray(Charsets.UTF_8)
        val secretFingerprint = sha256Hex(secretBytes)

        // find matching counter for replay keying
        var matchedCounter: Long? = null
        for (offset in window) {
            val candidate = generateHotp(secretBytes, currentCounter + offset, CODE_DIGITS, algorithm)
            if (MessageDigest.isEqual(candidate.toByteArray(Charsets.UTF_8), userCodeBytes)) {
                matchedCounter = currentCounter + offset
                break
            }
        }
        if (matchedCounter == null) return false

        if (rejectReplay) {
            val replayKey = "$secretFingerprint|$matchedCounter|$cleanCode"
            // prune expired
            val cutoff = nowEpochMillis - REPLAY_TTL_MS
            usedCodes.entries.removeIf { it.value < cutoff }
            // atomic put-if-absent; if already present, it's a replay
            val prev = usedCodes.putIfAbsent(replayKey, nowEpochMillis)
            if (prev != null) {
                return false // REPLAYED CODE - reject
            }
        }
        return true
    }

    fun generateCurrentCode(
        base32Secret: String,
        nowEpochMillis: Long = System.currentTimeMillis(),
        algorithm: MacAlgorithm = MacAlgorithm.HMAC_SHA1
    ): String {
        val secretBytes = decodeBase32(base32Secret)
        if (secretBytes.isEmpty()) return ""
        val currentCounter = (nowEpochMillis / 1000L) / TIME_STEP_SECONDS
        return generateHotp(secretBytes, currentCounter, CODE_DIGITS, algorithm)
    }

    private fun generateHotp(secret: ByteArray, counter: Long, digits: Int, algorithm: MacAlgorithm): String {
        val counterBytes = ByteBuffer.allocate(8).putLong(counter).array()
        val mac = Mac.getInstance(algorithm.macName)
        mac.init(SecretKeySpec(secret, algorithm.macName))
        val hash = mac.doFinal(counterBytes)

        val offset = hash[hash.size - 1].toInt() and 0x0F
        val binary = ((hash[offset].toInt() and 0x7F) shl 24) or
            ((hash[offset + 1].toInt() and 0xFF) shl 16) or
            ((hash[offset + 2].toInt() and 0xFF) shl 8) or
            (hash[offset + 3].toInt() and 0xFF)

        val otp = binary % 10.0.pow(digits).toInt()
        return otp.toString().padStart(digits, '0')
    }

    private fun sha256Hex(data: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(data)
        return digest.joinToString("") { "%02x".format(it) }
    }

    /** Resets replay cache (for tests). */
    fun clearReplayCacheForTests() { usedCodes.clear() }

    private fun decodeBase32(input: String): ByteArray {
        val clean = input.uppercase().filter { it in BASE32_ALPHABET }
        if (clean.isEmpty()) return ByteArray(0)
        val output = ArrayList<Byte>(clean.length * 5 / 8)
        var buffer = 0
        var bitsLeft = 0
        for (ch in clean) {
            val value = BASE32_ALPHABET.indexOf(ch)
            if (value < 0) continue
            buffer = (buffer shl 5) or value
            bitsLeft += 5
            if (bitsLeft >= 8) {
                output.add(((buffer shr (bitsLeft - 8)) and 0xFF).toByte())
                bitsLeft -= 8
            }
        }
        return output.toByteArray()
    }
}
