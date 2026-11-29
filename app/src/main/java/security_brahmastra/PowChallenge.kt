package security_brahmastra

import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap

/**
 * 5. `security_brahmastra/PowChallenge.kt`
 * Client-Side Proof-of-Work (Hashcash Anti-Bot) Solver & Header Verifier (`X-PoW-Proof`)
 * with bounded difficulty (safe on budget ARM devices) and single-use nonce replay protection.
 */
object PowChallenge {

    const val POW_HEADER_NAME = "X-PoW-Proof"
    private const val MAX_SOLVER_DIFFICULTY = 4
    private const val MAX_VERIFY_DIFFICULTY = 8
    private const val MAX_CONSUMED_NONCES = 1024

    // Thread-safe single-use replay cache. Bounded cap -> memory never leaks. Atomic `add` wins.
    private val consumedNonces: MutableSet<String> = ConcurrentHashMap.newKeySet()

    data class PowSolution(
        val nonce: String,
        val difficulty: Int,
        val counterSuffix: Long,
        val hashHex: String,
        val elapsedMs: Long
    ) {
        fun toHeaderValue(): String = "$nonce:$difficulty:$counterSuffix:$hashHex"
    }

    /**
     * Finds a `counterSuffix` such that `SHA256("$nonce:$counterSuffix")` starts with
     * `difficulty` leading hexadecimal `'0'` characters.
     */
    fun solvePoWChallenge(
        nonce: String,
        difficulty: Int = 4,
        maxIterations: Long = 2_000_000L
    ): PowSolution {
        val cleanNonce = nonce.replace(":", "_").trim().ifBlank { "wci_pow_${System.nanoTime()}" }
        val safeDifficulty = difficulty.coerceIn(1, MAX_SOLVER_DIFFICULTY)
        val safeMaxIter = maxIterations.coerceIn(1_000L, 2_000_000L)
        val targetPrefix = "0".repeat(safeDifficulty)
        val startMs = System.currentTimeMillis()
        val digest = MessageDigest.getInstance("SHA-256")

        var counter = 0L
        while (counter < safeMaxIter) {
            val candidate = "$cleanNonce:$counter"
            val hashBytes = digest.digest(candidate.toByteArray(Charsets.UTF_8))
            if (hasLeadingZeroHexNibbles(hashBytes, safeDifficulty)) {
                val hex = hashBytes.joinToString("") { "%02x".format(it) }
                if (hex.startsWith(targetPrefix)) {
                    return PowSolution(
                        nonce = cleanNonce,
                        difficulty = safeDifficulty,
                        counterSuffix = counter,
                        hashHex = hex,
                        elapsedMs = (System.currentTimeMillis() - startMs).coerceAtLeast(1L)
                    )
                }
            }
            counter++
        }
        val fallbackHex = digest.digest("$cleanNonce:$counter".toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
        return PowSolution(
            nonce = cleanNonce,
            difficulty = safeDifficulty,
            counterSuffix = counter,
            hashHex = fallbackHex,
            elapsedMs = (System.currentTimeMillis() - startMs).coerceAtLeast(1L)
        )
    }

    fun verifyPoWHeader(
        headerValue: String,
        expectedNonce: String? = null,
        minDifficulty: Int = 3,
        consumeNonce: Boolean = true,
        rejectReplay: Boolean = true
    ): Boolean {
        val parts = headerValue.trim().split(":")
        if (parts.size != 4) return false
        val nonce = parts[0].trim()
        val difficulty = parts[1].toIntOrNull() ?: return false
        val suffix = parts[2].toLongOrNull() ?: return false
        val claimedHash = parts[3].trim().lowercase()

        if (nonce.isBlank() || suffix < 0L) return false
        if (difficulty !in 1..MAX_VERIFY_DIFFICULTY) return false
        if (claimedHash.length != 64 || !claimedHash.all { it in '0'..'9' || it in 'a'..'f' }) return false
        if (expectedNonce != null && nonce != expectedNonce) return false
        if (difficulty < minDifficulty.coerceAtLeast(1)) return false
        val shouldRejectReplay = rejectReplay && consumeNonce
        if (shouldRejectReplay && consumedNonces.contains(nonce)) return false

        val prefix = "0".repeat(difficulty)
        if (!claimedHash.startsWith(prefix)) return false

        val actualHash = MessageDigest.getInstance("SHA-256")
            .digest("$nonce:$suffix".toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
        val valid = MessageDigest.isEqual(
            actualHash.toByteArray(Charsets.UTF_8),
            claimedHash.toByteArray(Charsets.UTF_8)
        )
        if (valid && shouldRejectReplay) {
            trimConsumedNonces()
            if (!consumedNonces.add(nonce)) return false
        }
        return valid
    }

    fun resetReplayCacheForTests() {
        consumedNonces.clear()
    }

    private fun trimConsumedNonces() {
        // Bounded memory: evict arbitrary oldest-ish entries when at cap (concurrent-safe).
        while (consumedNonces.size >= MAX_CONSUMED_NONCES) {
            val it = consumedNonces.iterator()
            if (!it.hasNext()) return
            it.next()
            runCatching { it.remove() }.onFailure {
                val first = consumedNonces.firstOrNull() ?: return
                consumedNonces.remove(first)
            }
        }
    }

    private fun hasLeadingZeroHexNibbles(bytes: ByteArray, nibbles: Int): Boolean {
        val fullZeroBytes = nibbles / 2
        for (i in 0 until fullZeroBytes) {
            if (bytes[i].toInt() != 0) return false
        }
        if (nibbles % 2 == 1) {
            val highNibble = (bytes[fullZeroBytes].toInt() ushr 4) and 0x0F
            if (highNibble != 0) return false
        }
        return true
    }
}
