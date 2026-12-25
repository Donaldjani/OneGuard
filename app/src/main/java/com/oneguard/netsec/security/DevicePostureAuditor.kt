package com.oneguard.netsec.security

import android.app.KeyguardManager
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import com.oneguard.netsec.data.DevicePostureReport
import com.oneguard.netsec.data.InstalledSecuritySuite
import com.oneguard.netsec.data.PostureCheckItem
import com.oneguard.netsec.data.RiskLevel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.time.LocalDate
import java.time.temporal.ChronoUnit

/**
 * Local, zero-telemetry Android security posture auditor.
 * Inspects OS hardening, security patch age, ADB/dev mode, root indicators,
 * VPN/Private DNS state, and installed third-party security suites
 * (AVG, Bitdefender, Kaspersky, McAfee, Norton, etc.) without interfering with them.
 */
object DevicePostureAuditor {

    private val KNOWN_SECURITY_SUITES: Map<String, String> = mapOf(
        "com.antivirus" to "AVG",
        "com.avg.cleaner" to "AVG",
        "com.bitdefender.security" to "Bitdefender",
        "com.bitdefender.antivirus" to "Bitdefender",
        "com.kms.free" to "Kaspersky",
        "com.kaspersky.secure.connection" to "Kaspersky",
        "com.wsandroid.suite" to "McAfee",
        "com.mcafee.vsm_android_sbm" to "McAfee",
        "com.symantec.mobilesecurity" to "Norton",
        "com.norton.mobilesecurity" to "Norton",
        "com.avast.android.mobilesecurity" to "Avast",
        "org.malwarebytes.antimalware" to "Malwarebytes",
        "com.eset.ems2.gp" to "ESET",
        "com.lookout" to "Lookout",
        "com.sophos.smsec" to "Sophos"
    )

    private val ROOT_BINARY_PATHS = listOf(
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/data/local/su",
        "/data/local/bin/su",
        "/data/local/xbin/su"
    )

    private val ROOT_PACKAGES = listOf(
        "com.topjohnwu.magisk",
        "io.github.vvb2060.magisk",
        "eu.chainfire.supersu",
        "me.weishu.kernelsu"
    )

    fun knownSuiteBrand(packageName: String): String? = KNOWN_SECURITY_SUITES[packageName]

    fun detectKnownSecuritySuites(installedPackages: List<Pair<String, String>>): List<InstalledSecuritySuite> =
        installedPackages.mapNotNull { (pkg, appName) ->
            val brand = KNOWN_SECURITY_SUITES[pkg] ?: return@mapNotNull null
            InstalledSecuritySuite(packageName = pkg, brandName = brand, appName = appName)
        }.sortedBy { it.brandName }

    fun patchAgeDays(patchLevel: String?, today: LocalDate = LocalDate.now()): Int? {
        if (patchLevel.isNullOrBlank()) return null
        return try {
            val parsed = LocalDate.parse(patchLevel.trim())
            val diff = ChronoUnit.DAYS.between(parsed, today).toInt()
            if (diff < 0) 0 else diff
        } catch (_: Throwable) {
            null
        }
    }

    fun scoreFromChecks(checks: List<PostureCheckItem>): Pair<Int, String> {
        var score = 100
        for (check in checks) {
            when (check.level) {
                RiskLevel.CRITICAL -> score -= 22
                RiskLevel.WARNING -> score -= 10
                RiskLevel.INFO, RiskLevel.SAFE -> Unit
            }
        }
        val clamped = score.coerceIn(0, 100)
        val grade = when {
            clamped >= 90 -> "A"
            clamped >= 78 -> "B"
            clamped >= 62 -> "C"
            clamped >= 45 -> "D"
            else -> "F"
        }
        return clamped to grade
    }

    suspend fun audit(
        context: Context,
        shieldRunning: Boolean,
        dohEnabled: Boolean
    ): DevicePostureReport = withContext(Dispatchers.IO) {
        val checks = mutableListOf<PostureCheckItem>()
        val pm = context.packageManager

        // 1. Screen lock
        val km = context.getSystemService(KeyguardManager::class.java)
        val deviceSecure = km?.isDeviceSecure == true
        checks += PostureCheckItem(
            id = "lock_screen",
            title = "Screen Lock & Biometrics",
            statusText = if (deviceSecure) "SECURED" else "MISSING",
            detail = if (deviceSecure) "Device PIN/pattern/biometric lock is active."
            else "No secure lock screen detected — enable PIN/fingerprint immediately.",
            level = if (deviceSecure) RiskLevel.SAFE else RiskLevel.CRITICAL,
            settingsAction = Settings.ACTION_SECURITY_SETTINGS
        )

        // 2. Android Security Patch Level
        val patchLevel = Build.VERSION.SECURITY_PATCH.orEmpty().ifBlank { "Unknown" }
        val patchAge = patchAgeDays(patchLevel)
        val patchCheckLevel = when {
            patchAge == null -> RiskLevel.INFO
            patchAge > 180 -> RiskLevel.CRITICAL
            patchAge > 90 -> RiskLevel.WARNING
            else -> RiskLevel.SAFE
        }
        val patchStatus = when {
            patchAge == null -> patchLevel
            patchAge > 180 -> "${patchAge}d old"
            patchAge > 90 -> "${patchAge}d old"
            else -> "Current (${patchAge}d)"
        }
        checks += PostureCheckItem(
            id = "security_patch",
            title = "Android Security Patch",
            statusText = patchStatus,
            detail = "Installed patch: $patchLevel. Keep ColorOS system updates current.",
            level = patchCheckLevel,
            settingsAction = Settings.ACTION_DEVICE_INFO_SETTINGS
        )

        // 3. USB Debugging (ADB)
        val adbEnabled = try {
            Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1
        } catch (_: Throwable) {
            false
        }
        checks += PostureCheckItem(
            id = "adb",
            title = "USB Debugging (ADB)",
            statusText = if (adbEnabled) "ENABLED" else "OFF",
            detail = if (adbEnabled) "ADB debugging is ON. Turn it off when not actively developing."
            else "USB debugging is disabled.",
            level = if (adbEnabled) RiskLevel.WARNING else RiskLevel.SAFE,
            settingsAction = Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS
        )

        // 4. Developer Options
        val devEnabled = try {
            Settings.Global.getInt(context.contentResolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1
        } catch (_: Throwable) {
            false
        }
        checks += PostureCheckItem(
            id = "dev_opts",
            title = "Developer Options",
            statusText = if (devEnabled) "ON" else "OFF",
            detail = if (devEnabled) "Developer options are visible. Disable if not needed."
            else "Developer options are disabled.",
            level = if (devEnabled) RiskLevel.INFO else RiskLevel.SAFE,
            settingsAction = Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS
        )

        // 5. Build Integrity / Root Heuristics
        val hasTestKeys = Build.TAGS?.contains("test-keys") == true
        val hasSuBinary = ROOT_BINARY_PATHS.any { try { File(it).exists() } catch (_: Throwable) { false } }
        val hasRootMgr = ROOT_PACKAGES.any { pkg ->
            try {
                pm.getPackageInfo(pkg, 0)
                true
            } catch (_: Throwable) {
                false
            }
        }
        val rootRisk = hasTestKeys || hasSuBinary || hasRootMgr
        checks += PostureCheckItem(
            id = "root_integrity",
            title = "OS Integrity / Root Check",
            statusText = if (rootRisk) "MODIFIED" else "CLEAN",
            detail = when {
                hasRootMgr -> "Root manager package detected on device."
                hasSuBinary -> "su binary found in system path."
                hasTestKeys -> "OS build signed with test-keys."
                else -> "No root binaries, root managers, or test-keys detected."
            },
            level = if (rootRisk) RiskLevel.CRITICAL else RiskLevel.SAFE
        )

        // 6. Active VPN Slot & Shield
        val cm = context.getSystemService(ConnectivityManager::class.java)
        val anyVpnActive = try {
            cm?.allNetworks?.any { net ->
                cm.getNetworkCapabilities(net)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
            } == true
        } catch (_: Throwable) {
            false
        }
        checks += PostureCheckItem(
            id = "vpn_shield",
            title = "Encrypted Traffic Shield",
            statusText = when {
                shieldRunning && dohEnabled -> "ONEGUARD DoH"
                shieldRunning -> "ONEGUARD ON"
                anyVpnActive -> "OTHER VPN"
                else -> "OFF"
            },
            detail = when {
                shieldRunning -> "OneGuard local VPN shield is actively filtering DNS/firewall traffic."
                anyVpnActive -> "Another VPN occupies Android's single VPN slot (turn it off to run OneGuard simultaneously)."
                else -> "No VPN shield is active. Enable OneGuard Shield for encrypted DNS & AdBlock."
            },
            level = if (shieldRunning || anyVpnActive) RiskLevel.SAFE else RiskLevel.WARNING,
            settingsAction = Settings.ACTION_VPN_SETTINGS
        )

        // 7. Battery Optimization (background continuity for ColorOS)
        val ignoringBattery = try {
            context.getSystemService(PowerManager::class.java)
                ?.isIgnoringBatteryOptimizations(context.packageName) == true
        } catch (_: Throwable) {
            false
        }
        checks += PostureCheckItem(
            id = "battery",
            title = "Background Protection Continuity",
            statusText = if (ignoringBattery) "UNRESTRICTED" else "OPTIMIZED",
            detail = if (ignoringBattery) "ColorOS won't kill OneGuard's shield in the background."
            else "Battery optimization may stop protection unexpectedly on ColorOS.",
            level = if (ignoringBattery) RiskLevel.SAFE else RiskLevel.WARNING,
            settingsAction = Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS
        )

        // 8. Third-Party Security Suite Awareness (never modifies or interferes with them)
        val installedLabels = try {
            pm.getInstalledPackages(0).mapNotNull { pkg ->
                val info = pkg.applicationInfo ?: return@mapNotNull null
                val label = try { pm.getApplicationLabel(info).toString() } catch (_: Throwable) { pkg.packageName }
                pkg.packageName to label
            }
        } catch (_: Throwable) {
            emptyList()
        }
        val detectedSuites = detectKnownSecuritySuites(installedLabels)
        checks += PostureCheckItem(
            id = "third_party_av",
            title = "Coexisting Security Suites",
            statusText = if (detectedSuites.isEmpty()) "NONE" else "${detectedSuites.size} FOUND",
            detail = if (detectedSuites.isEmpty()) {
                "Keep Google Play Protect enabled for cloud-backed APK malware signatures."
            } else {
                val names = detectedSuites.map { it.brandName }.distinct().joinToString(", ")
                "Detected: $names. OneGuard coexists safely (never disables them). Note: Android allows only 1 active VPN slot."
            },
            level = RiskLevel.INFO,
            settingsAction = Settings.ACTION_VPN_SETTINGS
        )

        val (score, grade) = scoreFromChecks(checks)
        DevicePostureReport(
            timestampMs = System.currentTimeMillis(),
            score = score,
            grade = grade,
            patchLevel = patchLevel,
            patchAgeDays = patchAge,
            installedSuites = detectedSuites,
            checks = checks
        )
    }
}
