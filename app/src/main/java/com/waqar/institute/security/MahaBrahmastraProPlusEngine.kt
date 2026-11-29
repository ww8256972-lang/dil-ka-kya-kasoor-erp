package com.waqar.institute.security

import android.accessibilityservice.AccessibilityServiceInfo
import android.content.Context
import android.hardware.display.DisplayManager
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.view.Display
import android.view.accessibility.AccessibilityManager
import com.example.security.HardwareKeystoreVault
import java.io.File
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Maha Brahmastra Pro+ Security Engine (Rules #6 to #10).
 *
 * Layered strictly on top of existing Maha Brahmastra Rules #1–#5 without modifying or
 * weakening any existing security control:
 * - Pro+ Rule #6: Native `/proc/self/maps` Executable Segment Integrity & Inline-Hook Scanner
 * - Pro+ Rule #7: Anti-Overlay, Screen-Share, VirtualDisplay & Remote-Control Accessibility Blocker
 * - Pro+ Rule #8: Per-Request Cryptographic Nonce + Monotonic Counter Anti-Replay Envelope
 * - Pro+ Rule #9: Canary Honeypot Trap Vault (Active Intrusion & Memory-Dump Detection)
 * - Pro+ Rule #10: Hardware Keystore Row-Level HMAC Seal (Anti-SQLite / Root Record Tampering)
 */
object MahaBrahmastraProPlusEngine {

    private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    private const val ROW_MAC_KEY_ALIAS = "wci_maha_brahmastra_row_mac_v1"
    private const val ENVELOPE_WINDOW_MS = 300_000L // 5-minute freshness window

    const val CANARY_KEY_MASTER = "__canary_root_master_key_v1"
    const val CANARY_KEY_EXAM_OVERRIDE = "__canary_exam_master_override"
    const val CANARY_KEY_SQLCIPHER_SEED = "__canary_sqlcipher_raw_seed"

    private const val CANARY_EXPECTED_PREFIX = "__canary_sealed_expected__"
    private const val PREF_KEY_MONOTONIC_COUNTER = "mb_rule8_monotonic_counter_v2"
    private const val PREF_KEY_ACTOR_COUNTER_PREFIX = "mb_rule8_actor_ctr_"
    private const val PREF_KEY_NONCE_STORE = "mb_rule8_consumed_nonces_v2"
    private const val PREF_KEY_ROW_MAC_FALLBACK = "mb_rule10_csprng_hmac_key_v2"
    private const val NONCE_TTL_MS = 3_600_000L // 1 hour retention window

    @Volatile
    private var boundAppContext: Context? = null

    @Volatile
    private var processScopedHmacFallbackKey: ByteArray? = null

    fun bindContext(context: Context) {
        boundAppContext = context.applicationContext ?: context
        hydrateRule8StateFromPrefs(boundAppContext)
    }

    private val SUSPICIOUS_MEMORY_HOOK_MARKERS = listOf(
        "frida-agent",
        "frida-gadget",
        "libfrida",
        "xposedbridge",
        "lsposed",
        "edxposed",
        "zygisk",
        "riru",
        "libsubstrate",
        "libsandhook",
        "libpine",
        "libwhale",
        "libdobby"
    )

    private val REMOTE_CONTROL_PACKAGE_MARKERS = listOf(
        "com.anydesk",
        "com.teamviewer",
        "com.carriez.flutter_hbb", // RustDesk
        "com.sand.airdroid",
        "com.koushikdutta.vysor",
        "autoclicker",
        "clickassistant",
        "tapping.auto"
    )

    private val monotonicCounter = AtomicLong(1_000L)
    private val lastAcceptedCounterByActor = ConcurrentHashMap<String, Long>()
    private val consumedNonces = ConcurrentHashMap<String, Long>()
    private val canaryStoreFallback = ConcurrentHashMap<String, String>()
    private val canaryExpectedFallback = ConcurrentHashMap<String, String>()
    @Volatile
    private var rule8Hydrated = false

    // =========================================================================
    // Pro+ Rule #6: Native /proc/self/maps Executable Segment Integrity Scanner
    // =========================================================================

    data class MemoryIntegrityReport(
        val isClean: Boolean,
        val executableSegmentCount: Int,
        val executableSegmentsDigestHex: String,
        val suspiciousLibrariesDetected: List<String>
    )

    private fun allowTestOverrides(): Boolean =
        com.example.BuildConfig.DEBUG ||
            android.os.Build.FINGERPRINT?.equals("robolectric", ignoreCase = true) == true

    /**
     * Scans `/proc/self/maps` (or supplied maps lines in debug/unit tests only) for `r-xp`
     * executable memory pages, detects injected hooking frameworks (Frida, Zygisk, LSPosed,
     * SandHook, Dobby, Substrate), and computes a SHA-256 fingerprint of executable mappings.
     */
    fun auditNativeExecutableMemorySegments(
        overrideMapsLines: List<String>? = null
    ): MemoryIntegrityReport {
        val effectiveOverride = if (allowTestOverrides()) overrideMapsLines else null
        val lines: List<String> = effectiveOverride ?: runCatching {
            val mapsFile = File("/proc/self/maps")
            if (mapsFile.exists() && mapsFile.canRead()) {
                mapsFile.useLines { seq -> seq.take(4000).toList() }
            } else {
                emptyList()
            }
        }.getOrDefault(emptyList())

        val suspicious = mutableListOf<String>()
        val digest = MessageDigest.getInstance("SHA-256")
        var execCount = 0

        for (rawLine in lines) {
            val line = rawLine.trim()
            if (line.isEmpty()) continue
            val lower = line.lowercase(Locale.US)
            val isExecutable = lower.contains(" r-xp ") || lower.contains(" rwxp ")
            val pathPart = line.substringAfterLast(' ', "").trim()
            val lowerPath = pathPart.lowercase(Locale.US)
            if (isExecutable) {
                execCount++
                digest.update(pathPart.toByteArray(Charsets.UTF_8))
            }
            for (marker in SUSPICIOUS_MEMORY_HOOK_MARKERS) {
                if (lowerPath.contains(marker) || (lower.contains(" rwxp ") && lower.contains(marker))) {
                    suspicious.add(marker)
                }
            }
            if (lower.contains(" rwxp ") && lower.contains("/memfd:")) {
                suspicious.add("anonymous_rwx_memfd_injection")
            }
        }

        val distinctSuspicious = suspicious.distinct()
        val digestHex = digest.digest().joinToString("") { "%02x".format(it) }
        return MemoryIntegrityReport(
            isClean = distinctSuspicious.isEmpty(),
            executableSegmentCount = execCount,
            executableSegmentsDigestHex = digestHex,
            suspiciousLibrariesDetected = distinctSuspicious
        )
    }

    // =========================================================================
    // Pro+ Rule #7: Anti-Overlay, Screen-Share & Remote-Control Exam Blocker
    // =========================================================================

    data class ScreenOverlayAndRemoteAuditReport(
        val isSafeForProctoredExam: Boolean,
        val externalOrVirtualDisplayCount: Int,
        val suspiciousAccessibilityPackages: List<String>,
        val blockingReason: String?
    )

    /**
     * Audits active displays (`DisplayManager`) for screen-mirroring/presentation/virtual displays
     * and inspects enabled `AccessibilityService` packages for remote-control or auto-clicker tools.
     * Simulation parameters are strictly ignored in Release builds.
     */
    fun auditOverlayScreenShareAndAccessibility(
        context: Context,
        simulatedExternalDisplayCount: Int? = null,
        simulatedAccessibilityPackages: List<String>? = null
    ): ScreenOverlayAndRemoteAuditReport {
        val allowSim = allowTestOverrides()
        val externalDisplays = (if (allowSim) simulatedExternalDisplayCount else null) ?: runCatching {
            val dm = context.getSystemService(Context.DISPLAY_SERVICE) as? DisplayManager
            val displays = dm?.displays ?: emptyArray()
            displays.count { d ->
                d.displayId != Display.DEFAULT_DISPLAY &&
                    ((d.flags and Display.FLAG_PRESENTATION) != 0 || d.name.contains("Virtual", ignoreCase = true) || d.name.contains("Cast", ignoreCase = true))
            }
        }.getOrDefault(0)

        val enabledPackages = (if (allowSim) simulatedAccessibilityPackages else null) ?: runCatching {
            val am = context.getSystemService(Context.ACCESSIBILITY_SERVICE) as? AccessibilityManager
            val list = am?.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK).orEmpty()
            list.mapNotNull { info -> info.resolveInfo?.serviceInfo?.packageName?.lowercase(Locale.US) }
        }.getOrDefault(emptyList())

        val flaggedAccessibility = enabledPackages.filter { pkg ->
            REMOTE_CONTROL_PACKAGE_MARKERS.any { marker -> pkg.contains(marker) }
        }.distinct()

        val reason = when {
            externalDisplays > 0 ->
                "Screen-mirroring or virtual display ($externalDisplays active) detected. Disconnect screen sharing before continuing."
            flaggedAccessibility.isNotEmpty() ->
                "Remote-control or automation accessibility service detected (${flaggedAccessibility.joinToString(", ")}). Disable it before continuing."
            else -> null
        }

        return ScreenOverlayAndRemoteAuditReport(
            isSafeForProctoredExam = reason == null,
            externalOrVirtualDisplayCount = externalDisplays,
            suspiciousAccessibilityPackages = flaggedAccessibility,
            blockingReason = reason
        )
    }

    // =========================================================================
    // Pro+ Rule #8: Per-Request Cryptographic Nonce + Monotonic Counter Envelope
    // =========================================================================

    data class SignedActionEnvelope(
        val actionType: String,
        val actorId: String,
        val payloadDigestHex: String,
        val nonceHex: String,
        val monotonicCounter: Long,
        val timestampEpochMs: Long,
        val hmacSealHex: String
    )

    @Synchronized
    private fun hydrateRule8StateFromPrefs(context: Context?) {
        val ctx = context ?: boundAppContext ?: return
        if (rule8Hydrated) return
        runCatching {
            val prefs = HardwareKeystoreVault.openEncryptedPreferences(ctx.applicationContext ?: ctx)
            val savedCtr = prefs.getLong(PREF_KEY_MONOTONIC_COUNTER, 1_000L)
            if (savedCtr > monotonicCounter.get()) {
                monotonicCounter.set(savedCtr)
            }
            val now = System.currentTimeMillis()
            val rawNonces = prefs.getString(PREF_KEY_NONCE_STORE, "").orEmpty()
            if (rawNonces.isNotBlank()) {
                rawNonces.split(';').forEach { entry ->
                    val parts = entry.split(':')
                    if (parts.size == 2) {
                        val ts = parts[1].toLongOrNull() ?: 0L
                        if (now - ts <= NONCE_TTL_MS) {
                            consumedNonces[parts[0]] = ts
                        }
                    }
                }
            }
            prefs.all.forEach { (k, v) ->
                if (k.startsWith(PREF_KEY_ACTOR_COUNTER_PREFIX) && v is Long) {
                    val actorId = k.removePrefix(PREF_KEY_ACTOR_COUNTER_PREFIX)
                    val prev = lastAcceptedCounterByActor[actorId] ?: 0L
                    if (v > prev) lastAcceptedCounterByActor[actorId] = v
                }
            }
            rule8Hydrated = true
        }
    }

    private fun persistRule8StateToPrefs(actorId: String?, actorCounter: Long?, nowEpochMs: Long) {
        val ctx = boundAppContext ?: return
        runCatching {
            val prefs = HardwareKeystoreVault.openEncryptedPreferences(ctx.applicationContext ?: ctx)
            // Prune expired nonces beyond TTL
            consumedNonces.entries.removeIf { (_, ts) -> (nowEpochMs - ts) > NONCE_TTL_MS }
            val serializedNonces = consumedNonces.entries
                .sortedByDescending { it.value }
                .take(256)
                .joinToString(";") { "${it.key}:${it.value}" }
            val editor = prefs.edit()
                .putLong(PREF_KEY_MONOTONIC_COUNTER, monotonicCounter.get())
                .putString(PREF_KEY_NONCE_STORE, serializedNonces)
            if (!actorId.isNullOrBlank() && actorCounter != null) {
                editor.putLong("$PREF_KEY_ACTOR_COUNTER_PREFIX$actorId", actorCounter)
            }
            editor.apply()
        }
    }

    /**
     * Issues a single-use cryptographic envelope with a CSPRNG 128-bit nonce, strictly increasing
     * persisted monotonic counter, and Keystore HMAC-SHA256 seal.
     */
    @Synchronized
    fun issueSignedActionEnvelope(
        actionType: String,
        actorId: String,
        payloadJson: String,
        nowEpochMs: Long = System.currentTimeMillis()
    ): SignedActionEnvelope {
        val cleanAction = actionType.replace("|", "_").trim()
        val cleanActor = actorId.replace("|", "_").trim()
        hydrateRule8StateFromPrefs(boundAppContext)
        val nonceBytes = ByteArray(16)
        SecureRandom().nextBytes(nonceBytes)
        val nonceHex = nonceBytes.joinToString("") { "%02x".format(it) }
        val counter = monotonicCounter.incrementAndGet()
        persistRule8StateToPrefs(actorId = null, actorCounter = null, nowEpochMs = nowEpochMs)
        val payloadDigestHex = sha256Hex(payloadJson)
        val canonical = "$cleanAction|$cleanActor|$payloadDigestHex|$nonceHex|$counter|$nowEpochMs"
        val hmacSealHex = computeKeystoreHmacHex(canonical)
        return SignedActionEnvelope(
            actionType = cleanAction,
            actorId = cleanActor,
            payloadDigestHex = payloadDigestHex,
            nonceHex = nonceHex,
            monotonicCounter = counter,
            timestampEpochMs = nowEpochMs,
            hmacSealHex = hmacSealHex
        )
    }

    /**
     * Verifies and consumes a [SignedActionEnvelope]. Rejects replayed nonces, stale timestamps,
     * regressed monotonic counters (persisted across process restarts), or tampered payloads/HMACs.
     */
    @Synchronized
    fun verifyAndConsumeActionEnvelope(
        envelope: SignedActionEnvelope,
        expectedPayloadJson: String,
        nowEpochMs: Long = System.currentTimeMillis()
    ): Boolean {
        if (envelope.nonceHex.isBlank() || envelope.actorId.isBlank() || envelope.actionType.isBlank()) {
            return false
        }
        if (envelope.actionType.contains('|') || envelope.actorId.contains('|') || envelope.monotonicCounter <= 0L) {
            return false
        }
        hydrateRule8StateFromPrefs(boundAppContext)
        if (kotlin.math.abs(nowEpochMs - envelope.timestampEpochMs) > ENVELOPE_WINDOW_MS) {
            return false
        }
        val expectedPayloadDigest = sha256Hex(expectedPayloadJson)
        if (!MessageDigest.isEqual(
                expectedPayloadDigest.toByteArray(Charsets.UTF_8),
                envelope.payloadDigestHex.toByteArray(Charsets.UTF_8)
            )
        ) {
            return false
        }
        val canonical = "${envelope.actionType}|${envelope.actorId}|${envelope.payloadDigestHex}|${envelope.nonceHex}|${envelope.monotonicCounter}|${envelope.timestampEpochMs}"
        val expectedHmac = computeKeystoreHmacHex(canonical)
        if (!MessageDigest.isEqual(
                expectedHmac.toByteArray(Charsets.UTF_8),
                envelope.hmacSealHex.toByteArray(Charsets.UTF_8)
            )
        ) {
            return false
        }
        if (consumedNonces.putIfAbsent(envelope.nonceHex, nowEpochMs) != null) {
            return false // Replayed nonce blocked
        }
        val prevCounter = lastAcceptedCounterByActor[envelope.actorId] ?: 0L
        if (envelope.monotonicCounter <= prevCounter) {
            return false // Monotonic counter regression blocked
        }
        lastAcceptedCounterByActor[envelope.actorId] = envelope.monotonicCounter
        persistRule8StateToPrefs(envelope.actorId, envelope.monotonicCounter, nowEpochMs)
        return true
    }

    // =========================================================================
    // Pro+ Rule #9: Canary Honeypot Trap Vault (Active Intrusion Trap)
    // =========================================================================

    data class CanaryAuditResult(
        val intact: Boolean,
        val triggeredTrapKey: String?,
        val alertMessage: String?
    )

    private fun generateRandomCanaryTrapValue(): String {
        val bytes = ByteArray(16)
        SecureRandom().nextBytes(bytes)
        return "WCI_TRAP_" + bytes.joinToString("") { "%02x".format(it) }
    }

    fun initializeCanaryHoneypotVault(context: Context?) {
        if (context != null) {
            bindContext(context)
        }
        val keys = listOf(CANARY_KEY_MASTER, CANARY_KEY_EXAM_OVERRIDE, CANARY_KEY_SQLCIPHER_SEED)
        val prefs = runCatching {
            (context ?: boundAppContext)?.let { HardwareKeystoreVault.openEncryptedPreferences(it.applicationContext ?: it) }
        }.getOrNull()
        val editor = prefs?.edit()
        for (key in keys) {
            val freshTrap = generateRandomCanaryTrapValue()
            canaryStoreFallback[key] = freshTrap
            canaryExpectedFallback[key] = freshTrap
            editor?.putString(key, freshTrap)
            editor?.putString("$CANARY_EXPECTED_PREFIX$key", freshTrap)
        }
        editor?.apply()
    }

    fun simulateCanaryTamperForTest(context: Context?, key: String, tamperedValue: String) {
        canaryStoreFallback[key] = tamperedValue
        runCatching {
            val prefs = (context ?: boundAppContext)?.let {
                HardwareKeystoreVault.openEncryptedPreferences(it.applicationContext ?: it)
            }
            prefs?.edit()?.putString(key, tamperedValue)?.apply()
        }
    }

    fun verifyCanaryIntactOrAlert(context: Context?): CanaryAuditResult {
        if (context != null) {
            bindContext(context)
        }
        val prefs = runCatching {
            (context ?: boundAppContext)?.let { HardwareKeystoreVault.openEncryptedPreferences(it.applicationContext ?: it) }
        }.getOrNull()

        val keys = listOf(CANARY_KEY_MASTER, CANARY_KEY_EXAM_OVERRIDE, CANARY_KEY_SQLCIPHER_SEED)
        for (key in keys) {
            val expected = runCatching { prefs?.getString("$CANARY_EXPECTED_PREFIX$key", null) }.getOrNull()
                ?: canaryExpectedFallback[key]
            val actual = runCatching { prefs?.getString(key, null) }.getOrNull()
                ?: canaryStoreFallback[key]
            if (expected == null && actual == null) {
                initializeCanaryHoneypotVault(context)
                return CanaryAuditResult(intact = true, triggeredTrapKey = null, alertMessage = null)
            }
            if (expected == null || actual == null ||
                !MessageDigest.isEqual(actual.toByteArray(Charsets.UTF_8), expected.toByteArray(Charsets.UTF_8))
            ) {
                val msg = "CRITICAL_HONEYPOT_TRIGGERED: Decoy canary key '$key' was modified or probed in local vault."
                runCatching {
                    security_brahmastra.HoneypotSentinel.triggerShadowMode(
                        reason = "CANARY_TRAP_TAMPERED:$key",
                        metadata = mapOf("actorId" to "local_vault_monitor", "trapKey" to key)
                    )
                }
                return CanaryAuditResult(
                    intact = false,
                    triggeredTrapKey = key,
                    alertMessage = msg
                )
            }
        }
        return CanaryAuditResult(intact = true, triggeredTrapKey = null, alertMessage = null)
    }

    // =========================================================================
    // Pro+ Rule #10: Hardware Keystore Row-Level MAC (Anti-Root Record Tampering)
    // =========================================================================

    fun computeRecordRowMac(
        recordType: String,
        recordId: String,
        canonicalFields: String
    ): String {
        val payload = "ROW_MAC_V1|$recordType|$recordId|$canonicalFields"
        return computeKeystoreHmacHex(payload)
    }

    fun verifyRecordRowMac(
        recordType: String,
        recordId: String,
        canonicalFields: String,
        expectedMacHex: String
    ): Boolean {
        if (expectedMacHex.isBlank()) return false
        val actualMac = computeRecordRowMac(recordType, recordId, canonicalFields)
        return MessageDigest.isEqual(
            actualMac.toByteArray(Charsets.UTF_8),
            expectedMacHex.toByteArray(Charsets.UTF_8)
        )
    }

    fun resetStateForTests(context: Context? = null) {
        consumedNonces.clear()
        lastAcceptedCounterByActor.clear()
        monotonicCounter.set(1_000L)
        rule8Hydrated = false
        runCatching {
            (context ?: boundAppContext)?.let { ctx ->
                val prefs = HardwareKeystoreVault.openEncryptedPreferences(ctx.applicationContext ?: ctx)
                val editor = prefs.edit()
                    .remove(PREF_KEY_MONOTONIC_COUNTER)
                    .remove(PREF_KEY_NONCE_STORE)
                prefs.all.keys.filter { it.startsWith(PREF_KEY_ACTOR_COUNTER_PREFIX) }.forEach { editor.remove(it) }
                editor.commit()
            }
        }
        initializeCanaryHoneypotVault(context)
    }

    /** Simulates a process restart clearing RAM caches while preserving EncryptedSharedPreferences (for unit tests). */
    internal fun clearMemoryOnlyForRestartTest() {
        consumedNonces.clear()
        lastAcceptedCounterByActor.clear()
        monotonicCounter.set(1_000L)
        rule8Hydrated = false
    }

    private fun sha256Hex(input: String): String =
        MessageDigest.getInstance("SHA-256")
            .digest(input.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }

    @Synchronized
    private fun resolveCsprngHmacFallbackBytes(): ByteArray {
        val ctx = boundAppContext
        if (ctx != null) {
            val persisted = runCatching {
                SecurityVault.getOrCreateNamedAes256KeyBytes(ctx, PREF_KEY_ROW_MAC_FALLBACK)
            }.getOrNull()
            if (persisted != null && persisted.size == 32) {
                return persisted
            }
        }
        val existing = processScopedHmacFallbackKey
        if (existing != null) return existing
        return ByteArray(32).also { SecureRandom().nextBytes(it) }.also { processScopedHmacFallbackKey = it }
    }

    private fun computeKeystoreHmacHex(data: String): String {
        val bytes = data.toByteArray(Charsets.UTF_8)
        return runCatching {
            val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            val secretKey = if (ks.containsAlias(ROW_MAC_KEY_ALIAS)) {
                (ks.getEntry(ROW_MAC_KEY_ALIAS, null) as KeyStore.SecretKeyEntry).secretKey
            } else {
                val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, KEYSTORE_PROVIDER)
                val spec = KeyGenParameterSpec.Builder(
                    ROW_MAC_KEY_ALIAS,
                    KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
                ).setDigests(KeyProperties.DIGEST_SHA256).build()
                keyGen.init(spec)
                keyGen.generateKey()
            }
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(secretKey)
            mac.doFinal(bytes).joinToString("") { "%02x".format(it) }
        }.getOrElse {
            val fallbackSecret = resolveCsprngHmacFallbackBytes()
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(fallbackSecret, "HmacSHA256"))
            mac.doFinal(bytes).joinToString("") { "%02x".format(it) }
        }
    }
}
