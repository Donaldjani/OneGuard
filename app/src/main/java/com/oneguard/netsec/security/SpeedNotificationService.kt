package com.oneguard.netsec.security

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.TrafficStats
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import com.oneguard.netsec.MainActivity
import com.oneguard.netsec.OneGuardApp
import com.oneguard.netsec.R
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * Optional ColorOS-friendly ongoing notification displaying live download/upload throughput (KB/s or Mbps).
 */
class SpeedNotificationService : Service() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        return try {
            if (intent?.action == ACTION_STOP) {
                _running.value = false
                try { stopForeground(STOP_FOREGROUND_REMOVE) } catch (_: Throwable) {}
                try { stopSelf() } catch (_: Throwable) {}
                return START_NOT_STICKY
            }

            _running.value = true
            val initial = buildNotif("Measuring…", "Live throughput meter active")
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    try {
                        startForeground(NOTIF_ID, initial, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
                    } catch (_: Throwable) {
                        startForeground(NOTIF_ID, initial)
                    }
                } else {
                    startForeground(NOTIF_ID, initial)
                }
            } catch (_: Throwable) {
                _running.value = false
                try { stopSelf() } catch (_: Throwable) {}
                return START_NOT_STICKY
            }

            scope.launch {
                var prevRx = TrafficStats.getTotalRxBytes().coerceAtLeast(0L)
                var prevTx = TrafficStats.getTotalTxBytes().coerceAtLeast(0L)
                val nm = getSystemService(NotificationManager::class.java)
                while (isActive && _running.value) {
                    delay(1500L)
                    val rx = TrafficStats.getTotalRxBytes().coerceAtLeast(0L)
                    val tx = TrafficStats.getTotalTxBytes().coerceAtLeast(0L)
                    val rxPerSec = ((rx - prevRx).coerceAtLeast(0L)) / 1.5
                    val txPerSec = ((tx - prevTx).coerceAtLeast(0L)) / 1.5
                    prevRx = rx
                    prevTx = tx
                    try {
                        nm?.notify(
                            NOTIF_ID,
                            buildNotif(
                                "↓ ${formatRate(rxPerSec)}   ↑ ${formatRate(txPerSec)}",
                                "OneGuard live network meter"
                            )
                        )
                    } catch (_: Throwable) {}
                }
            }
            START_STICKY
        } catch (_: Throwable) {
            _running.value = false
            try { stopSelf() } catch (_: Throwable) {}
            START_NOT_STICKY
        }
    }

    private fun buildNotif(title: String, body: String): Notification {
        val openPi = PendingIntent.getActivity(
            this, 31, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stopPi = PendingIntent.getService(
            this, 32, Intent(this, SpeedNotificationService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, OneGuardApp.CHANNEL_VPN)
            .setSmallIcon(R.drawable.ic_shield_stat)
            .setContentTitle(title)
            .setContentText(body)
            .setOnlyAlertOnce(true)
            .setOngoing(true)
            .setContentIntent(openPi)
            .addAction(0, "Hide", stopPi)
            .build()
    }

    private fun formatRate(bytesPerSec: Double): String {
        val mbps = (bytesPerSec * 8.0) / 1_000_000.0
        return if (mbps >= 1.0) "${"%.1f".format(mbps)} Mbps"
        else "${"%.0f".format(bytesPerSec / 1024.0)} KB/s"
    }

    override fun onDestroy() {
        _running.value = false
        scope.cancel()
        super.onDestroy()
    }

    companion object {
        private const val NOTIF_ID = 1002
        const val ACTION_STOP = "com.oneguard.netsec.speed.STOP"
        private val _running = MutableStateFlow(false)
        val running: StateFlow<Boolean> = _running.asStateFlow()

        fun start(context: Context) {
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    context.startForegroundService(Intent(context, SpeedNotificationService::class.java))
                } else {
                    context.startService(Intent(context, SpeedNotificationService::class.java))
                }
            } catch (_: Throwable) {
                _running.value = false
            }
        }

        fun stop(context: Context) {
            try {
                context.startService(Intent(context, SpeedNotificationService::class.java).apply { action = ACTION_STOP })
            } catch (_: Throwable) {
                _running.value = false
            }
        }
    }
}
