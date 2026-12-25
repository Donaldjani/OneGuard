package com.oneguard.netsec.security

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.oneguard.netsec.OneGuardApp
import com.oneguard.netsec.data.RiskLevel
import java.util.concurrent.Executors

/**
 * Real-time install-time security monitor.
 * Automatically inspects newly installed or updated apps on-device using AppThreatScanner
 * and sends a high-priority notification only for WARNING or CRITICAL heuristic risks.
 */
class PackageInstallMonitor : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_PACKAGE_ADDED && action != Intent.ACTION_PACKAGE_REPLACED) return
        val pkgName = intent.data?.schemeSpecificPart ?: return
        if (pkgName == context.packageName) return

        val app = context.applicationContext as? OneGuardApp ?: return
        if (!app.prefs.realtimeAppScanEnabled) return

        val pendingResult = goAsync()
        executor.execute {
            try {
                val result = AppThreatScanner.scanSinglePackage(app, pkgName)
                if (result != null &&
                    (result.level == RiskLevel.WARNING || result.level == RiskLevel.CRITICAL)
                ) {
                    val topReason = result.reasons.firstOrNull() ?: "Suspicious permissions"
                    app.alertNotifier.notifySuspiciousApp(
                        appName = result.appName,
                        packageName = result.packageName,
                        score = result.riskScore,
                        topReason = topReason
                    )
                }
            } catch (_: Throwable) {
                // Never crash on background package scan
            } finally {
                try { pendingResult.finish() } catch (_: Throwable) {}
            }
        }
    }

    companion object {
        private val executor = Executors.newSingleThreadExecutor { r ->
            Thread(r, "OneGuard-InstallScan").apply { isDaemon = true }
        }
    }
}
