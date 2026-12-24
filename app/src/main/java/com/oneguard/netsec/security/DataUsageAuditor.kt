package com.oneguard.netsec.security

import android.app.AppOpsManager
import android.app.usage.NetworkStats
import android.app.usage.NetworkStatsManager
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.os.Build
import android.os.Process
import com.oneguard.netsec.data.AppDataUsageItem
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Per-app Wi-Fi vs. Cellular data usage auditor via Android NetworkStatsManager (requires Usage Access, no root).
 */
class DataUsageAuditor(private val context: Context) {

    fun hasUsageAccess(): Boolean {
        val appOps = context.getSystemService(Context.APP_OPS_SERVICE) as? AppOpsManager ?: return false
        val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            appOps.unsafeCheckOpNoThrow(
                AppOpsManager.OPSTR_GET_USAGE_STATS,
                Process.myUid(),
                context.packageName
            )
        } else {
            @Suppress("DEPRECATION")
            appOps.checkOpNoThrow(
                AppOpsManager.OPSTR_GET_USAGE_STATS,
                Process.myUid(),
                context.packageName
            )
        }
        return mode == AppOpsManager.MODE_ALLOWED
    }

    suspend fun loadUsage(daysBack: Int = 7): List<AppDataUsageItem> = withContext(Dispatchers.IO) {
        if (!hasUsageAccess()) return@withContext emptyList()
        val nsm = context.getSystemService(Context.NETWORK_STATS_SERVICE) as? NetworkStatsManager
            ?: return@withContext emptyList()
        val pm = context.packageManager

        val endMs = System.currentTimeMillis()
        val startMs = endMs - (daysBack.coerceIn(1, 30) * 24L * 60L * 60L * 1000L)

        val wifiByUid = HashMap<Int, Long>()
        val cellByUid = HashMap<Int, Long>()

        fun collect(transport: Int, target: HashMap<Int, Long>) {
            try {
                @Suppress("DEPRECATION")
                val stats = nsm.querySummary(transport, null, startMs, endMs) ?: return
                val bucket = NetworkStats.Bucket()
                while (stats.hasNextBucket()) {
                    stats.getNextBucket(bucket)
                    val uid = bucket.uid
                    if (uid >= Process.FIRST_APPLICATION_UID) {
                        val bytes = bucket.rxBytes + bucket.txBytes
                        target[uid] = (target[uid] ?: 0L) + bytes
                    }
                }
                stats.close()
            } catch (_: Exception) {}
        }

        @Suppress("DEPRECATION")
        collect(ConnectivityManager.TYPE_WIFI, wifiByUid)
        @Suppress("DEPRECATION")
        collect(ConnectivityManager.TYPE_MOBILE, cellByUid)

        val allUids = (wifiByUid.keys + cellByUid.keys).toSet()
        allUids.mapNotNull { uid ->
            val w = wifiByUid[uid] ?: 0L
            val m = cellByUid[uid] ?: 0L
            val total = w + m
            if (total < 10_000L) return@mapNotNull null
            val pkg = pm.getPackagesForUid(uid)?.firstOrNull() ?: return@mapNotNull null
            val label = try {
                pm.getApplicationLabel(pm.getApplicationInfo(pkg, PackageManager.GET_META_DATA)).toString()
            } catch (_: Exception) {
                pkg
            }
            AppDataUsageItem(uid, pkg, label, w, m, total)
        }.sortedByDescending { it.totalBytes }.take(30)
    }
}
