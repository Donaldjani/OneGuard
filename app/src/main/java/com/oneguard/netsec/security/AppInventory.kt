package com.oneguard.netsec.security

import android.Manifest
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import com.oneguard.netsec.data.InstalledAppInfo
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

class AppInventory(private val context: Context) {

    suspend fun loadNetworkApps(blockedPackages: Set<String>): List<InstalledAppInfo> =
        withContext(Dispatchers.IO) {
            val pm = context.packageManager
            val packages = try {
                pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
            } catch (_: Exception) {
                emptyList()
            }

            packages.mapNotNull { pkg ->
                if (pkg.packageName == context.packageName) return@mapNotNull null
                val hasInternet = pkg.requestedPermissions?.contains(Manifest.permission.INTERNET) == true
                if (!hasInternet) return@mapNotNull null
                val appInfo = pkg.applicationInfo ?: return@mapNotNull null
                val isSystem = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                val label = try {
                    pm.getApplicationLabel(appInfo).toString()
                } catch (_: Exception) {
                    pkg.packageName
                }
                val icon = try {
                    pm.getApplicationIcon(appInfo)
                } catch (_: Exception) {
                    null
                }
                InstalledAppInfo(
                    packageName = pkg.packageName,
                    appName = label,
                    isSystem = isSystem,
                    blocked = pkg.packageName in blockedPackages,
                    icon = icon
                )
            }.sortedWith(
                compareByDescending<InstalledAppInfo> { it.blocked }
                    .thenBy { it.isSystem }
                    .thenBy { it.appName.lowercase() }
            )
        }
}
