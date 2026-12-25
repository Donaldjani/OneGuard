package com.oneguard.netsec.security

import android.Manifest
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.oneguard.netsec.MainActivity
import com.oneguard.netsec.OneGuardApp
import com.oneguard.netsec.R
import com.oneguard.netsec.data.GuardPreferences
import com.oneguard.netsec.data.RiskLevel
import com.oneguard.netsec.data.WifiAuditReport

class AlertNotifier(
    private val context: Context,
    private val prefs: GuardPreferences
) {
    private val lastSent = HashMap<String, Long>()

    fun evaluateAndNotifyWifi(report: WifiAuditReport) {
        if (!prefs.alertsEnabled || !report.connected) return
        when {
            report.evilTwinDetected -> sendAlert(
                key = "evil_twin:${report.ssid}",
                id = 2001,
                title = "Rogue AP / Evil Twin Warning",
                body = "Conflicting security detected for \"${report.ssid}\". Enable DNS Shield or disconnect.",
                cooldownMs = 5 * 60_000L
            )
            report.dnsHijackSuspected -> sendAlert(
                key = "dns_hijack:${report.ssid}",
                id = 2002,
                title = "DNS Hijacking Suspected",
                body = report.dnsHijackDetail.take(140),
                cooldownMs = 5 * 60_000L
            )
            report.securityLevel == RiskLevel.CRITICAL -> sendAlert(
                key = "weak_wifi:${report.ssid}",
                id = 2003,
                title = "Unencrypted / Weak Wi-Fi (${report.securityType})",
                body = "Connected to \"${report.ssid}\". Turn on OneGuard DNS Shield to encrypt DNS queries.",
                cooldownMs = 10 * 60_000L
            )
        }
    }

    fun notifyUnknownLanDevices(count: Int, subnet: String) {
        if (!prefs.alertsEnabled || count <= 0) return
        sendAlert(
            key = "lan_unknown:$subnet:$count",
            id = 2004,
            title = "$count Unknown Device(s) on LAN",
            body = "Newly detected devices on $subnet. Open the LAN tab to inspect and trust known ones.",
            cooldownMs = 10 * 60_000L
        )
    }

    fun notifyIdsAnomaly(anomaly: com.oneguard.netsec.data.IdsAnomaly) {
        if (!prefs.alertsEnabled) return
        sendAlert(
            key = "ids:${anomaly.target}",
            id = 2005,
            title = anomaly.title,
            body = "${anomaly.target}: ${anomaly.detail}",
            cooldownMs = 2 * 60_000L
        )
    }

    fun notifySuspiciousApp(appName: String, packageName: String, score: Int, topReason: String) {
        if (!prefs.alertsEnabled || !prefs.realtimeAppScanEnabled) return
        sendAlert(
            key = "app_risk:$packageName:$score",
            id = 2006 + (packageName.hashCode() and 0x3F),
            title = "App Security Warning: $appName",
            body = "Risk $score/100 ($topReason). Open OneGuard Pro Suite to inspect or uninstall.",
            cooldownMs = 15 * 60_000L
        )
    }

    fun notifyPostureWarning(title: String, detail: String) {
        if (!prefs.alertsEnabled || !prefs.postureAlertsEnabled) return
        sendAlert(
            key = "posture:$title",
            id = 2080,
            title = title,
            body = detail,
            cooldownMs = 60 * 60_000L
        )
    }

    private fun sendAlert(
        key: String,
        id: Int,
        title: String,
        body: String,
        cooldownMs: Long
    ) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                context, Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) return
        }
        val now = System.currentTimeMillis()
        synchronized(lastSent) {
            val prev = lastSent[key] ?: 0L
            if (now - prev < cooldownMs) return
            lastSent[key] = now
        }

        val intent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pending = PendingIntent.getActivity(
            context,
            id,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val notification = NotificationCompat.Builder(context, OneGuardApp.CHANNEL_ALERTS)
            .setSmallIcon(R.drawable.ic_shield_stat)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .setContentIntent(pending)
            .build()

        val nm = context.getSystemService(NotificationManager::class.java)
        nm?.notify(id, notification)
    }
}
