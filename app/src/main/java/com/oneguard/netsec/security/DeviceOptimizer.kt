package com.oneguard.netsec.security

import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.BatteryManager
import android.os.Build
import android.os.Environment
import android.os.PowerManager
import android.os.StatFs
import com.oneguard.netsec.data.DeviceTelemetry
import java.io.File

/**
 * Honest, non-root device telemetry & optimization helper.
 * Reads real RAM, storage, battery temperature, power-save, and thermal state,
 * computes a clean health score, and provides deep links to ColorOS system controls.
 */
object DeviceOptimizer {

    fun computeHealthScore(
        ramAvailPct: Int,
        storageFreePct: Int,
        batteryTempC: Float,
        lowMemory: Boolean,
        powerSaveMode: Boolean
    ): Int {
        var score = 100
        when {
            lowMemory || ramAvailPct < 10 -> score -= 22
            ramAvailPct < 18 -> score -= 10
        }
        when {
            storageFreePct < 8 -> score -= 25
            storageFreePct < 15 -> score -= 12
        }
        when {
            batteryTempC >= 43f -> score -= 20
            batteryTempC >= 39f -> score -= 10
        }
        if (powerSaveMode) score -= 5
        return score.coerceIn(0, 100)
    }

    fun readTelemetry(context: Context): DeviceTelemetry {
        val am = context.getSystemService(ActivityManager::class.java)
        val memInfo = ActivityManager.MemoryInfo()
        try { am?.getMemoryInfo(memInfo) } catch (_: Throwable) {}

        val stat = try {
            StatFs(Environment.getDataDirectory().path)
        } catch (_: Throwable) {
            null
        }
        val storageTotal = stat?.totalBytes ?: 0L
        val storageFree = stat?.availableBytes ?: 0L

        val batteryIntent = try {
            context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        } catch (_: Throwable) {
            null
        }
        val level = batteryIntent?.getIntExtra(BatteryManager.EXTRA_LEVEL, -1) ?: -1
        val scale = batteryIntent?.getIntExtra(BatteryManager.EXTRA_SCALE, 100) ?: 100
        val batteryPct = if (level >= 0 && scale > 0) ((level * 100f) / scale).toInt() else -1
        val tempTenths = batteryIntent?.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, 0) ?: 0
        val tempC = tempTenths / 10f
        val status = batteryIntent?.getIntExtra(BatteryManager.EXTRA_STATUS, -1) ?: -1
        val charging = status == BatteryManager.BATTERY_STATUS_CHARGING || status == BatteryManager.BATTERY_STATUS_FULL

        val pm = context.getSystemService(PowerManager::class.java)
        val powerSave = try { pm?.isPowerSaveMode == true } catch (_: Throwable) { false }
        val thermalLabel = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            when (try { pm?.currentThermalStatus ?: 0 } catch (_: Throwable) { 0 }) {
                PowerManager.THERMAL_STATUS_NONE -> "Cool"
                PowerManager.THERMAL_STATUS_LIGHT -> "Warm"
                PowerManager.THERMAL_STATUS_MODERATE -> "Moderate"
                PowerManager.THERMAL_STATUS_SEVERE -> "Hot"
                PowerManager.THERMAL_STATUS_CRITICAL -> "Critical"
                PowerManager.THERMAL_STATUS_EMERGENCY,
                PowerManager.THERMAL_STATUS_SHUTDOWN -> "Emergency"
                else -> "Normal"
            }
        } else {
            if (tempC >= 42f) "Hot" else if (tempC >= 37f) "Warm" else "Normal"
        }

        val cacheBytes = dirSize(context.cacheDir) + (context.externalCacheDir?.let { dirSize(it) } ?: 0L)
        val ramPct = if (memInfo.totalMem > 0L) ((memInfo.availMem * 100L) / memInfo.totalMem).toInt() else 50
        val storagePct = if (storageTotal > 0L) ((storageFree * 100L) / storageTotal).toInt() else 50

        return DeviceTelemetry(
            ramTotalBytes = memInfo.totalMem,
            ramAvailableBytes = memInfo.availMem,
            lowMemory = memInfo.lowMemory,
            storageTotalBytes = storageTotal,
            storageFreeBytes = storageFree,
            batteryLevelPct = batteryPct,
            batteryTempC = tempC,
            isCharging = charging,
            powerSaveMode = powerSave,
            thermalStatusLabel = thermalLabel,
            oneGuardCacheBytes = cacheBytes,
            healthScore = computeHealthScore(ramPct, storagePct, tempC, memInfo.lowMemory, powerSave)
        )
    }

    private fun dirSize(dir: File?): Long {
        if (dir == null || !dir.exists()) return 0L
        var total = 0L
        val files = dir.listFiles() ?: return 0L
        for (f in files) {
            total += if (f.isDirectory) dirSize(f) else f.length().coerceAtLeast(0L)
        }
        return total
    }
}
