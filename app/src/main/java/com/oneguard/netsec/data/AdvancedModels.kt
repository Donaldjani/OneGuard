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
