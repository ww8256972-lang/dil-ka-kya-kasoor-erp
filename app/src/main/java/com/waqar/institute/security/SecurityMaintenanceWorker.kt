package com.waqar.institute.security

import android.content.Context
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.example.BuildConfig
import kotlinx.coroutines.withTimeoutOrNull
import java.util.concurrent.TimeUnit

/**
 * Battery-friendly periodic background maintenance (`SecurityMaintenanceWorker.kt`).
 *
 * Schedules `ExistingPeriodicWorkPolicy.KEEP`, `setRequiresBatteryNotLow(true)`, and keeps heavy
 * security maintenance OFF the UI lifecycle. Real checks only; no fake success.
 */
class SecurityMaintenanceWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val ctx = applicationContext

        val auditOk = runCatching {
            withTimeoutOrNull(8_000L) { ServerAuditHashChainClient.verifyServerAuditHashChain(ctx).valid }
        }.getOrNull() == true

        val revocationChecked = runCatching {
            withTimeoutOrNull(5_000L) {
                DeviceRevocationGuard.evaluateStartupAndResume(ctx)
                true
            }
        }.getOrNull() == true

        // SignedDirectApkUpdateVerifier checks. Installed release cert must match official allowlist;
        // no private key; no pending update is NOT fabricated as a valid signed update.
        val signedUpdateAnchorOk = runCatching {
            SignedDirectApkUpdateVerifier.isInstalledReleaseCertificateSha256Match(
                ctx,
                BuildConfig.EXPECTED_RELEASE_CERT_SHA256,
            )
        }.getOrDefault(false)

        // No pending APK is not fabricated as a valid signed update; base app trust anchor is checked.
        return if (auditOk && revocationChecked && signedUpdateAnchorOk) {
            Result.success()
        } else {
            // Do not silently mark success; WorkManager retries later. No security state is weakened.
            Result.retry()
        }
    }

    companion object {
        const val WORK_NAME = "wci_security_maintenance_periodic"

        fun schedulePeriodic(context: Context) {
            val appCtx = context.applicationContext ?: context
            val constraints = Constraints.Builder()
                .setRequiresBatteryNotLow(true)
                .build()
            val request = PeriodicWorkRequestBuilder<SecurityMaintenanceWorker>(6, TimeUnit.HOURS)
                .setConstraints(constraints)
                .build()
            WorkManager.getInstance(appCtx).enqueueUniquePeriodicWork(
                WORK_NAME,
                ExistingPeriodicWorkPolicy.KEEP,
                request,
            )
        }
    }
}
