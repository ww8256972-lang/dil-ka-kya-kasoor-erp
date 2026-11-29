package com.waqar.institute.security

import android.app.Activity
import android.content.Context
import android.graphics.Bitmap
import android.os.Build
import android.os.PowerManager
import android.view.Choreographer
import android.view.View
import android.view.WindowManager
import com.example.BuildConfig
import com.example.security.HardwareKeystoreVault
import com.example.security.PreExamSecurityGate
import com.waqar.institute.biometric.FaceLivenessManager
import com.waqar.institute.biometric.TeacherGpsGeofenceVerifier
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import math_brahmastra_native.TremorFftSentinel
import quantum_physical_shield.PrnuSensorFingerprint
import quantum_physical_shield.ThermalClockDriftEngine
import quantum_physical_shield.UltrasonicSonarLiveness
import java.util.concurrent.atomic.AtomicInteger

/**
 * Zero-Hang 3-Tier Security Governor for budget 3-4 GB phones (`ZeroHangSecurityGovernor.kt`).
 *
 * **Never** runs blocking security work on Jetpack Compose UI thread. Dedicated bounded dispatcher
 * caps concurrency at 2. Every non-critical check has `withTimeoutOrNull`. Optional physical sensors
 * are adaptive-throttled under sustained jank / severe thermal pressure; Tier0/Tier1 cryptographic,
 * auth, and anti-tamper protections are **never** disabled.
 */
object ZeroHangSecurityGovernor {

    const val SECURITY_PARALLELISM_LIMIT = 2
    const val NON_CRITICAL_CHECK_TIMEOUT_MS = 2_500L
    const val TIER1_DEFER_MS = 2_000L
    const val TIER0_COLD_START_BUDGET_MS = 50L
    const val TIER2_CHECK_TIMEOUT_MS = 1_800L

    // HARD CAP: 2 background security threads so security never starves Compose rendering.
    private val securityDispatcher = Dispatchers.Default.limitedParallelism(SECURITY_PARALLELISM_LIMIT)

    @Volatile
    private var nonCriticalThrottled: Boolean = false

    data class Tier0Report(
        val flagSecureArmed: Boolean,
        val keystoreReady: Boolean,
        val apkSigningCertSha256Match: Boolean,
        val coldStartBudgetMs: Long = TIER0_COLD_START_BUDGET_MS,
    )

    data class Tier1Report(
        val nativeCpp20Armed: Boolean,
        val raspTamperClean: Boolean,
        val antiHookClean: Boolean,
        val deviceRevocationChecked: Boolean,
        val playIntegrityDirectApkChecked: Boolean,
        val brahmastra26Armed: Boolean,
    )

    /** Tier 0: cold start <50ms. No heavy I/O, no network, no sensor sampling, no blocking crypto. */
    fun initTier0CriticalSync(
        context: Context,
        activity: Activity? = null,
        portalRole: String = "student",
        isAuthenticated: Boolean = true,
        allowAdminSecureOverride: Boolean = false,
    ): Tier0Report {
        val appCtx = context.applicationContext ?: context

        // FLAG_SECURE + screenshot/overlay protections (fast, no I/O).
        val flagSecureArmed = runCatching {
            WindowSecureManager.applyPortalSecurity(
                activity = activity,
                portalRole = portalRole,
                isAuthenticated = isAuthenticated,
                allowAdminSecureOverride = allowAdminSecureOverride,
            )
            val window = activity?.window
            val alreadySecure = ((window?.attributes?.flags ?: 0) and WindowManager.LayoutParams.FLAG_SECURE) != 0
            val portalProtected = WindowSecureManager.isPortalProtected(portalRole, isAuthenticated, allowAdminSecureOverride)
            // Even if activity is null at app startup, Compose `BindPortalWindowSecurity` re-applies;
            // Tier0 itself arms `FLAG_SECURE` whenever an Activity is available.
            if (activity != null && portalProtected) {
                window?.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
            }
            alreadySecure || (activity != null && portalProtected)
        }.getOrDefault(false)

        // Hardware Keystore / SecurityVault readiness (no network, no heavy I/O).
        val hardwareKeystoreReady = runCatching {
            HardwareKeystoreVault.isStrongBoxSupported(appCtx)
            true
        }.getOrDefault(false)
        val securityVaultReady = runCatching {
            SecurityVault.getOrCreateHardwareMasterKey(appCtx)
            true
        }.getOrDefault(false)
        val keystoreReady = hardwareKeystoreReady && securityVaultReady

        // Fast APK signing-cert SHA-256 check against official allowlist. Fail closed.
        val apkSigningCertSha256Match = runCatching {
            SignedDirectApkUpdateVerifier.isInstalledReleaseCertificateSha256Match(
                appCtx,
                BuildConfig.EXPECTED_RELEASE_CERT_SHA256,
            )
        }.getOrDefault(false)

        return Tier0Report(
            flagSecureArmed = flagSecureArmed,
            keystoreReady = keystoreReady,
            apkSigningCertSha256Match = apkSigningCertSha256Match,
        )
    }

    /** Tier 1: deferred 2000ms after first frame; bounded dispatcher; per-check timeout; never UI. */
    fun armTier1BackgroundAsync(context: Context, scope: CoroutineScope): Job {
        val appCtx = context.applicationContext ?: context
        return scope.launch(securityDispatcher) {
            kotlinx.coroutines.delay(TIER1_DEFER_MS)
            runTier1BackgroundAsync(appCtx)
        }
    }

    /** Heavy native + Brahmastra arming routed through bounded dispatcher + timeout. */
    suspend fun runTier1BackgroundAsync(context: Context): Tier1Report = withContext(securityDispatcher) {
        val appCtx = context.applicationContext ?: context

        val defenseStatus = runBoundedSecurityCheck { NativeSecurityBridge.initializeDefenseGradeSecurity(appCtx, !BuildConfig.DEBUG) }
        val nativeCpp20Armed = defenseStatus?.let {
            it.apkSignatureIntact &&
                !it.inlineHooksDetected &&
                it.polymorphicCodeIntact &&
                it.debuggerWatchdogActive
        } == true
        val raspTamperClean = runBoundedSecurityCheck {
            val v = EnterpriseRaspShield.evaluateAndEnforceTamperTrap(appCtx)
            v.isMemoryClean && !v.tamperTrapTriggered
        } == true
        val antiHookClean = runBoundedSecurityCheck { AntiHookManager.runComprehensiveHookScan().isClean } == true
        val deviceRevocationChecked = runBoundedSecurityCheck {
            DeviceRevocationGuard.evaluateStartupAndResume(appCtx)
            true
        } == true
        val playIntegrityDirectApkChecked = runBoundedSecurityCheck {
            PlayIntegrityEnforcer.requestHardwareIntegrityVerdict(appCtx)
        } == true

        // 26-module arming is heavy; route through this bounded dispatcher + timeout (never UI).
        val brahmastra26Armed = runBoundedSecurityCheck(TIER1_DEFER_MS + NON_CRITICAL_CHECK_TIMEOUT_MS) {
            BrahmastraUnifiedWiringOrchestrator.bootstrapAll26BrahmastraModules(appCtx)
            true
        } == true

        Tier1Report(
            nativeCpp20Armed = nativeCpp20Armed,
            raspTamperClean = raspTamperClean,
            antiHookClean = antiHookClean,
            deviceRevocationChecked = deviceRevocationChecked,
            playIntegrityDirectApkChecked = playIntegrityDirectApkChecked,
            brahmastra26Armed = brahmastra26Armed,
        )
    }

    /** Tier 2: only for Exam / Biometric / Admin sensitive flows. Off-main-thread; strict timeout. */
    suspend fun runTier2OnDemand(
        context: Context,
        activity: Activity? = null,
        bitmap: Bitmap? = null,
        sensitiveFlow: String = "exam",
    ): Map<String, Boolean> = withContext(securityDispatcher) {
        val appCtx = context.applicationContext ?: context
        val results = linkedMapOf<String, Boolean>()
        val throttle = isNonCriticalThrottled()

        // Exam display / kiosk
        results["examNoExternalDisplay"] = runBoundedSecurityCheck(TIER2_CHECK_TIMEOUT_MS) {
            !ExamDisplayAndKioskShield.hasExternalOrVirtualDisplay(appCtx)
        } == true
        results["preExamCleared"] = runBoundedSecurityCheck(TIER2_CHECK_TIMEOUT_MS) {
            PreExamSecurityGate.sanitizeAndAuditExamEnvironment(appCtx).isClearedToStartExam
        } == true

        // Face liveness (real evaluator; empty series fails closed, no fabricated frames)
        results["faceLiveness"] = runBoundedSecurityCheck(TIER2_CHECK_TIMEOUT_MS) {
            val verdict = FaceLivenessManager.evaluateFrameTelemetrySeries(emptyList(), null)
            verdict is FaceLivenessManager.LivenessSequenceVerdict.Passed
        } == true

        // Teacher GPS geofence (real location; null/missing permission fails closed)
        results["teacherGpsGeofence"] = runBoundedSecurityCheck(TIER2_CHECK_TIMEOUT_MS) {
            val verdict = TeacherGpsGeofenceVerifier.verifyTeacherLocationBeforeBiometric(appCtx, timeoutMs = 1_000L)
            verdict is TeacherGpsGeofenceVerifier.GeofenceVerificationResult.InsidePremises
        } == true

        // Ultrasonic sonar: optional; adaptive throttle skips under sustained jank/thermal pressure.
        results["ultrasonicSonarLiveness"] = if (throttle) {
            false // optional sensor throttled; caller falls back to CameraX + ML Kit liveness
        } else runBoundedSecurityCheck(TIER2_CHECK_TIMEOUT_MS) {
            UltrasonicSonarLiveness.evaluateHardwareSonarOutcome(appCtx) ==
                UltrasonicSonarLiveness.StructuredLivenessOutcome.VERIFIED_3D
        } == true

        // PRNU: optional real sensor analysis; no synthetic data.
        results["prnuSensorFingerprint"] = runBoundedSecurityCheck(TIER2_CHECK_TIMEOUT_MS) {
            if (bitmap == null) false else PrnuSensorFingerprint.extractFromBitmap(bitmap).isAuthenticPhysicalCmos
        } == true

        // Tremor FFT: only real hardware samples; no synthetic wave.
        results["tremorFftSentinel"] = runBoundedSecurityCheck(TIER2_CHECK_TIMEOUT_MS) {
            TremorFftSentinel.analyzeLatestLiveWindow()?.isGenuineHumanHand == true
        } == true

        // Thermal calibration: optional; throttle skips under thermal pressure. Never disables crypto.
        results["thermalClockDrift"] = if (throttle) {
            false
        } else runBoundedSecurityCheck(TIER2_CHECK_TIMEOUT_MS) {
            ThermalClockDriftEngine.runMicroMatrixThermalCalibration(4, appCtx).isPhysicalSiliconThermodynamics
        } == true

        results
    }

    /** Every non-critical check has strict timeout + `runCatching`; never throws to UI. */
    suspend fun <T> runBoundedSecurityCheck(
        timeoutMs: Long = NON_CRITICAL_CHECK_TIMEOUT_MS,
        block: suspend () -> T,
    ): T? = withContext(securityDispatcher) {
        withTimeoutOrNull(timeoutMs.coerceIn(50L, 10_000L)) {
            runCatching { block() }.getOrNull()
        }
    }

    /** Test/harness accessor for bounded-parallelism property; securityDispatcher itself stays private. */
    fun securityParallelismLimit(): Int = SECURITY_PARALLELISM_LIMIT

    fun isNonCriticalThrottled(): Boolean = nonCriticalThrottled

    /**
     * Adaptive frame-drop + thermal throttler. Sustained jank or severe thermal status throttles
     * optional Tier2 physical sensors; falls back to Camera liveness. NEVER disables Tier0/1.
     */
    fun attachFrameJankMonitor(view: View, context: Context) {
        val appCtx = context.applicationContext ?: context
        val choreographer = Choreographer.getInstance()
        val sampleCounter = AtomicInteger(0)
        val jankCounter = AtomicInteger(0)
        var lastFrameNanos = 0L

        val callback = object : Choreographer.FrameCallback {
            override fun doFrame(frameTimeNanos: Long) {
                val last = lastFrameNanos
                if (last != 0L) {
                    val deltaMs = (frameTimeNanos - last) / 1_000_000.0
                    if (deltaMs > 32.0) jankCounter.incrementAndGet()
                    if (sampleCounter.incrementAndGet() >= 30) {
                        val thermalSevere = runCatching {
                            val pm = appCtx.getSystemService(Context.POWER_SERVICE) as? PowerManager
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && pm != null) {
                                val s = pm.currentThermalStatus
                                s >= PowerManager.THERMAL_STATUS_SEVERE
                            } else false
                        }.getOrDefault(false)
                        nonCriticalThrottled = jankCounter.get() >= 3 || thermalSevere
                        sampleCounter.set(0)
                        jankCounter.set(0)
                    }
                }
                lastFrameNanos = frameTimeNanos
                choreographer.postFrameCallback(this)
            }
        }
        choreographer.postFrameCallback(callback)
    }
}
