package com.oneguard.netsec.data

enum class NetworkProfile(val label: String, val description: String) {
    AUTO("Auto", "Switches automatically based on Wi-Fi / 5G state"),
    HOME_WIFI("Home Wi-Fi", "Balanced AdBlock, DoH racing & trusted LAN"),
    PUBLIC_WIFI("Public Wi-Fi", "Strict DoH+DoT, Aggressive AdBlock & Evil Twin alerts"),
    MOBILE_5G("Mobile 5G", "Data-saver blocking, telemetry off & cached DNS")
}

data class IdsAnomaly(
    val id: Long,
    val timestampMs: Long,
    val title: String,
    val target: String,
    val detail: String,
    val level: RiskLevel
)

data class LinkOutageEvent(
    val timestampMs: Long,
    val networkLabel: String,
    val reason: String,
    val level: RiskLevel
)

data class LinkHealthSnapshot(
    val connected: Boolean = false,
    val activeTransport: String = "None",
    val validated: Boolean = false,
    val captivePortal: Boolean = false,
    val wifiAvailable: Boolean = false,
    val cellularAvailable: Boolean = false,
    val dualLinkReady: Boolean = false,
    val gatewayRttMs: Double? = null,
    val statusText: String = "Checking…",
    val statusLevel: RiskLevel = RiskLevel.INFO,
    val captiveAutoPaused: Boolean = false,
    val wifiInterface: String = "",
    val wifiDownMbps: Int = 0,
    val cellularInterface: String = "",
    val cellularDownMbps: Int = 0,
    val cellularNote: String = "",
    val outages: List<LinkOutageEvent> = emptyList()
)

data class AppDataUsageItem(
    val uid: Int,
    val packageName: String,
    val appName: String,
    val wifiBytes: Long,
    val mobileBytes: Long,
    val totalBytes: Long
)

data class BleTrackerItem(
    val address: String,
    val name: String,
    val vendorHint: String,
    val rssi: Int,
    val seenCount: Int,
    val lastSeenMs: Long,
    val isSuspicious: Boolean
)

data class PhishingScanReport(
    val inputUrl: String,
    val host: String,
    val riskScore: Int, // 0 = safe, 100 = critical scam
    val level: RiskLevel,
    val verdict: String,
    val findings: List<SecurityFinding>,
    val finalRedirectUrl: String = ""
)

data class SelfTestCheckItem(
    val name: String,
    val passed: Boolean,
    val detail: String,
    val level: RiskLevel
)

data class ShieldSelfTestReport(
    val timestampMs: Long = 0L,
    val score: Int = 0,
    val grade: String = "?",
    val checks: List<SelfTestCheckItem> = emptyList()
)

data class PrivacyScorecard(
    val score: Int,
    val trackerHits: Long,
    val telemetryHits: Long,
    val adHits: Long,
    val malwareHits: Long,
    val topNoisyTargets: List<Pair<String, Long>>
)

data class RouterCheckReport(
    val gatewayIp: String,
    val reachable: Boolean,
    val openRisks: List<OpenPortResult>,
    val summary: String,
    val level: RiskLevel
)

data class InstalledSecuritySuite(
    val packageName: String,
    val brandName: String,
    val appName: String
)

data class PostureCheckItem(
    val id: String,
    val title: String,
    val statusText: String,
    val detail: String,
    val level: RiskLevel,
    val settingsAction: String? = null
)

data class DevicePostureReport(
    val timestampMs: Long = 0L,
    val score: Int = 0,
    val grade: String = "?",
    val patchLevel: String = "Unknown",
    val patchAgeDays: Int? = null,
    val installedSuites: List<InstalledSecuritySuite> = emptyList(),
    val checks: List<PostureCheckItem> = emptyList()
)

data class AppThreatItem(
    val packageName: String,
    val appName: String,
    val versionName: String,
    val isSystem: Boolean,
    val isSideloaded: Boolean,
    val installerLabel: String,
    val isDebugSigned: Boolean,
    val certSha256Short: String,
    val riskScore: Int,
    val level: RiskLevel,
    val reasons: List<String>,
    val securitySuiteBrand: String? = null
)

data class ApkScanReport(
    val fileName: String,
    val packageName: String,
    val appName: String,
    val versionName: String,
    val sha256: String,
    val isDebugSigned: Boolean,
    val riskScore: Int,
    val level: RiskLevel,
    val reasons: List<String>,
    val error: String? = null
)

data class FullSuiteScanSummary(
    val timestampMs: Long = 0L,
    val overallScore: Int = 0,
    val grade: String = "?",
    val highRiskApps: Int = 0,
    val warningApps: Int = 0,
    val totalAppsScanned: Int = 0,
    val postureIssues: Int = 0,
    val detectedSuitesCount: Int = 0
)

enum class ShredMode(val label: String, val passes: Int, val description: String) {
    QUICK_ZERO("1-Pass Zero", 1, "Fast zero-fill overwrite + unlink"),
    DOD_3PASS("3-Pass DoD", 3, "0x00 → 0xFF → SecureRandom + sync"),
    DEEP_7PASS("7-Pass Deep", 7, "Multi-pattern + SecureRandom + sync")
}

data class ShredFileResult(
    val name: String,
    val bytesOverwritten: Long,
    val passesCompleted: Int,
    val deleted: Boolean,
    val error: String? = null
)

data class JunkCandidate(
    val uriString: String,
    val name: String,
    val sizeBytes: Long,
    val category: String,
    val reason: String,
    val lastModifiedMs: Long,
    val sha256Short: String = ""
)

data class JunkScanReport(
    val folderLabel: String,
    val filesScanned: Int,
    val totalReclaimableBytes: Long,
    val candidates: List<JunkCandidate>,
    val error: String? = null
)

enum class OptimizerProfile(
    val label: String,
    val shortDesc: String,
    val dnsCacheEntries: Int,
    val hedgedDoh: Boolean,
    val aggressiveAdBlock: Boolean,
    val realtimeAppScan: Boolean,
    val postureAlerts: Boolean
) {
    MAX_PROTECTION("Max Security", "All shields, racing & live scans ON", 384, true, true, true, true),
    BALANCED("Balanced", "Strong defense + efficient battery", 300, true, false, true, true),
    ULTRA_BATTERY("Battery Saver", "Minimal wakeups & lean DNS cache", 128, false, false, false, true),
    GAMING_LOW_LATENCY("Gaming / Low Ping", "Large DNS cache + DoH race, no popups", 512, true, false, false, false)
}

data class DeviceTelemetry(
    val ramTotalBytes: Long = 0L,
    val ramAvailableBytes: Long = 0L,
    val lowMemory: Boolean = false,
    val storageTotalBytes: Long = 0L,
    val storageFreeBytes: Long = 0L,
    val batteryLevelPct: Int = -1,
    val batteryTempC: Float = 0f,
    val isCharging: Boolean = false,
    val powerSaveMode: Boolean = false,
    val thermalStatusLabel: String = "Normal",
    val oneGuardCacheBytes: Long = 0L,
    val healthScore: Int = 100
)

enum class AdaptiveSensitivity(val label: String, val multiplier: Double) {
    CONSERVATIVE("Conservative", 0.78),
    BALANCED("Balanced", 1.0),
    STRICT("Strict", 1.25),
    PARANOID("Paranoid", 1.50)
}

data class DomainRiskEvaluation(
    val domain: String,
    val score: Int,
    val level: RiskLevel,
    val entropy: Double,
    val matchedTokens: List<String>,
    val breakdown: List<String>
)

data class AdaptiveModelStats(
    val safeSamples: Int = 0,
    val threatSamples: Int = 0,
    val learnedTokensCount: Int = 0,
    val baselineHoursObserved: Int = 0,
    val lastTrainedAtMs: Long = 0L,
    val avgHourlyQueries: Double = 0.0,
    val topThreatTokens: List<Pair<String, Double>> = emptyList(),
    val topSafeTokens: List<Pair<String, Double>> = emptyList()
)
