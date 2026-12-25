package com.oneguard.netsec.security

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.OpenableColumns
import com.oneguard.netsec.data.ApkScanReport
import com.oneguard.netsec.data.AppThreatItem
import com.oneguard.netsec.data.RiskLevel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayInputStream
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/**
 * On-device heuristic app & APK threat scanner (zero cloud, zero telemetry).
 * Checks high-risk permission combinations (banking trojan/dropper/spyware patterns),
 * sideload install source, and signing certificate details (SHA-256 + debug cert).
 * Note: complements—does not replace—Play Protect's cloud malware signatures.
 */
object AppThreatScanner {

    private val TRUSTED_INSTALLERS = mapOf(
        "com.android.vending" to "Google Play",
        "com.heytap.market" to "ColorOS App Market",
        "com.oppo.market" to "ColorOS App Market",
        "com.oneplus.store" to "OnePlus Store",
        "com.sec.android.app.samsungapps" to "Galaxy Store",
        "com.amazon.venezia" to "Amazon Appstore",
        "org.fdroid.fdroid" to "F-Droid"
    )

    data class HeuristicResult(
        val score: Int,
        val level: RiskLevel,
        val reasons: List<String>
    )

    fun scoreAppHeuristics(
        permissions: Set<String>,
        isSystem: Boolean,
        isSideloaded: Boolean,
        isDebugSigned: Boolean,
        isKnownSecuritySuite: Boolean = false
    ): HeuristicResult {
        if (isKnownSecuritySuite) {
            return HeuristicResult(
                score = 0,
                level = RiskLevel.SAFE,
                reasons = listOf("Known security suite (excluded from heuristic risk scoring)")
            )
        }
        var score = 0
        val reasons = mutableListOf<String>()

        val hasInternet = "android.permission.INTERNET" in permissions
        val hasOverlay = "android.permission.SYSTEM_ALERT_WINDOW" in permissions
        val hasAccessibility = "android.permission.BIND_ACCESSIBILITY_SERVICE" in permissions
        val hasReadSms = "android.permission.READ_SMS" in permissions
        val hasReceiveSms = "android.permission.RECEIVE_SMS" in permissions
        val hasInstallPkgs = "android.permission.REQUEST_INSTALL_PACKAGES" in permissions
        val hasQueryAll = "android.permission.QUERY_ALL_PACKAGES" in permissions
        val hasMic = "android.permission.RECORD_AUDIO" in permissions
        val hasCallLog = "android.permission.READ_CALL_LOG" in permissions
        val hasContacts = "android.permission.READ_CONTACTS" in permissions
        val hasBgLocation = "android.permission.ACCESS_BACKGROUND_LOCATION" in permissions
        val hasWriteSecure = "android.permission.WRITE_SECURE_SETTINGS" in permissions
        val hasCamera = "android.permission.CAMERA" in permissions

        if (!isSystem && isSideloaded) {
            score += 18
            reasons += "Sideloaded outside trusted app stores"
        }
        if (!isSystem && isDebugSigned) {
            score += 22
            reasons += "Signed with a debug/development certificate"
        }
        if (!isSystem && hasOverlay && hasInternet && (hasReadSms || hasReceiveSms || hasAccessibility)) {
            score += 42
            reasons += "Overlay + network + SMS/Accessibility combo (banking-trojan risk)"
        } else if (!isSystem && hasAccessibility && hasInternet) {
            score += 24
            reasons += "Requests Accessibility + network access"
        }
        if (!isSystem && (hasReadSms || hasReceiveSms) && hasInternet) {
            score += 26
            reasons += "Can read/receive SMS/OTPs and transmit over internet"
        }
        if (!isSystem && hasInstallPkgs && hasQueryAll) {
            score += 20
            reasons += "Can inspect all apps and request installing new APKs"
        } else if (!isSystem && hasInstallPkgs && isSideloaded) {
            score += 16
            reasons += "Sideloaded app can request installing additional APKs"
        }
        if (!isSystem && hasMic && hasCallLog && hasInternet) {
            score += 32
            reasons += "Microphone + call log + internet (stalkerware risk)"
        } else if (!isSystem && hasMic && hasCamera && hasBgLocation && hasInternet && isSideloaded) {
            score += 30
            reasons += "Sideloaded app combines mic, camera, background location & internet"
        }
        if (!isSystem && hasBgLocation && hasContacts && hasInternet) {
            score += 15
            reasons += "Background location + contacts + internet"
        }
        if (!isSystem && hasWriteSecure) {
            score += 22
            reasons += "Requests WRITE_SECURE_SETTINGS"
        }

        val clamped = score.coerceIn(0, 100)
        val level = when {
            clamped >= 55 -> RiskLevel.CRITICAL
            clamped >= 25 -> RiskLevel.WARNING
            clamped > 0 -> RiskLevel.INFO
            else -> RiskLevel.SAFE
        }
        return HeuristicResult(clamped, level, reasons)
    }

    suspend fun scanInstalledApps(
        context: Context,
        includeSystem: Boolean = false
    ): List<AppThreatItem> = withContext(Dispatchers.IO) {
        val pm = context.packageManager
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            @Suppress("DEPRECATION")
            PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNATURES
        }

        val packages = try {
            pm.getInstalledPackages(flags)
        } catch (_: Throwable) {
            emptyList()
        }

        packages.mapNotNull { pkg ->
            if (pkg.packageName == context.packageName) return@mapNotNull null
            val info = pkg.applicationInfo ?: return@mapNotNull null
            val isSystem = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            if (isSystem && !includeSystem) return@mapNotNull null
            inspectPackageInfo(pm, pkg, isSystem)
        }.sortedWith(
            compareByDescending<AppThreatItem> { it.riskScore }
                .thenBy { it.appName.lowercase() }
        )
    }

    fun scanSinglePackage(context: Context, packageName: String): AppThreatItem? {
        if (packageName == context.packageName) return null
        val pm = context.packageManager
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            @Suppress("DEPRECATION")
            PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNATURES
        }
        return try {
            val pkg = pm.getPackageInfo(packageName, flags)
            val info = pkg.applicationInfo ?: return null
            val isSystem = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            inspectPackageInfo(pm, pkg, isSystem)
        } catch (_: Throwable) {
            null
        }
    }

    suspend fun scanApkUri(context: Context, uri: Uri): ApkScanReport = withContext(Dispatchers.IO) {
        val fileName = resolveDisplayName(context, uri) ?: "selected.apk"
        val tempFile = java.io.File(context.cacheDir, "oneguard_apk_scan.apk")
        try {
            val md = MessageDigest.getInstance("SHA-256")
            context.contentResolver.openInputStream(uri)?.use { input ->
                tempFile.outputStream().use { out ->
                    val buf = ByteArray(16 * 1024)
                    var total = 0L
                    while (true) {
                        val n = input.read(buf)
                        if (n <= 0) break
                        total += n
                        if (total > 250L * 1024L * 1024L) {
                            throw IllegalStateException("APK exceeds 250 MB safety limit")
                        }
                        md.update(buf, 0, n)
                        out.write(buf, 0, n)
                    }
                }
            } ?: return@withContext ApkScanReport(
                fileName = fileName,
                packageName = "",
                appName = fileName,
                versionName = "",
                sha256 = "",
                isDebugSigned = false,
                riskScore = 0,
                level = RiskLevel.WARNING,
                reasons = emptyList(),
                error = "Could not open selected file."
            )

            val sha256 = md.digest().joinToString("") { "%02x".format(it) }
            val pm = context.packageManager
            val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNING_CERTIFICATES
            } else {
                @Suppress("DEPRECATION")
                PackageManager.GET_PERMISSIONS or PackageManager.GET_SIGNATURES
            }
            @Suppress("DEPRECATION")
            val archiveInfo = pm.getPackageArchiveInfo(tempFile.absolutePath, flags)
                ?: return@withContext ApkScanReport(
                    fileName = fileName,
                    packageName = "",
                    appName = fileName,
                    versionName = "",
                    sha256 = sha256,
                    isDebugSigned = false,
                    riskScore = 0,
                    level = RiskLevel.WARNING,
                    reasons = listOf("File is not a valid Android APK package"),
                    error = "Invalid or corrupted APK archive."
                )

            val perms = archiveInfo.requestedPermissions?.toSet() ?: emptySet()
            val (isDebug, _) = extractCertInfo(archiveInfo)
            val suiteBrand = DevicePostureAuditor.knownSuiteBrand(archiveInfo.packageName)
            val scored = scoreAppHeuristics(
                permissions = perms,
                isSystem = false,
                isSideloaded = true,
                isDebugSigned = isDebug,
                isKnownSecuritySuite = suiteBrand != null
            )
            ApkScanReport(
                fileName = fileName,
                packageName = archiveInfo.packageName,
                appName = archiveInfo.packageName,
                versionName = archiveInfo.versionName.orEmpty(),
                sha256 = sha256,
                isDebugSigned = isDebug,
                riskScore = scored.score,
                level = scored.level,
                reasons = scored.reasons
            )
        } catch (t: Throwable) {
            ApkScanReport(
                fileName = fileName,
                packageName = "",
                appName = fileName,
                versionName = "",
                sha256 = "",
                isDebugSigned = false,
                riskScore = 0,
                level = RiskLevel.WARNING,
                reasons = emptyList(),
                error = "${t.javaClass.simpleName}: ${t.message}"
            )
        } finally {
            try { tempFile.delete() } catch (_: Throwable) {}
        }
    }

    private fun inspectPackageInfo(
        pm: PackageManager,
        pkg: PackageInfo,
        isSystem: Boolean
    ): AppThreatItem {
        val info = pkg.applicationInfo
        val appName = if (info != null) {
            try { pm.getApplicationLabel(info).toString() } catch (_: Throwable) { pkg.packageName }
        } else pkg.packageName

        val installerPkg = getInstallerPackage(pm, pkg.packageName)
        val trustedLabel = installerPkg?.let { TRUSTED_INSTALLERS[it] }
        val isSideloaded = !isSystem && trustedLabel == null
        val installerLabel = when {
            isSystem -> "System"
            trustedLabel != null -> trustedLabel
            !installerPkg.isNullOrBlank() -> installerPkg
            else -> "Unknown / APK"
        }

        val (isDebugSigned, shaShort) = extractCertInfo(pkg)
        val perms = pkg.requestedPermissions?.toSet() ?: emptySet()
        val suiteBrand = DevicePostureAuditor.knownSuiteBrand(pkg.packageName)
        val scored = scoreAppHeuristics(
            permissions = perms,
            isSystem = isSystem,
            isSideloaded = isSideloaded,
            isDebugSigned = isDebugSigned,
            isKnownSecuritySuite = suiteBrand != null
        )

        return AppThreatItem(
            packageName = pkg.packageName,
            appName = appName,
            versionName = pkg.versionName.orEmpty(),
            isSystem = isSystem,
            isSideloaded = isSideloaded,
            installerLabel = installerLabel,
            isDebugSigned = isDebugSigned,
            certSha256Short = shaShort,
            riskScore = scored.score,
            level = scored.level,
            reasons = scored.reasons,
            securitySuiteBrand = suiteBrand
        )
    }

    private fun getInstallerPackage(pm: PackageManager, packageName: String): String? = try {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            pm.getInstallSourceInfo(packageName).installingPackageName
        } else {
            @Suppress("DEPRECATION")
            pm.getInstallerPackageName(packageName)
        }
    } catch (_: Throwable) {
        null
    }

    private fun extractCertInfo(pkg: PackageInfo): Pair<Boolean, String> {
        return try {
            val sigBytes = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val si = pkg.signingInfo ?: return false to "—"
                val arr = if (si.hasMultipleSigners()) si.apkContentsSigners else si.signingCertificateHistory
                arr?.firstOrNull()?.toByteArray()
            } else {
                @Suppress("DEPRECATION")
                pkg.signatures?.firstOrNull()?.toByteArray()
            } ?: return false to "—"

            val sha = MessageDigest.getInstance("SHA-256").digest(sigBytes)
                .joinToString("") { "%02x".format(it) }.take(12)
            val cert = CertificateFactory.getInstance("X.509")
                .generateCertificate(ByteArrayInputStream(sigBytes)) as? X509Certificate
            val subject = cert?.subjectX500Principal?.name.orEmpty()
            val isDebug = subject.contains("CN=Android Debug", ignoreCase = true)
            isDebug to sha
        } catch (_: Throwable) {
            false to "—"
        }
    }

    private fun resolveDisplayName(context: Context, uri: Uri): String? = try {
        context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) c.getString(0) else null
        }
    } catch (_: Throwable) {
        null
    }
}
