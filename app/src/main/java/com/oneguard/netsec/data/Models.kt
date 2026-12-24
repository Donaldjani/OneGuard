package com.oneguard.netsec.data

import android.graphics.drawable.Drawable

enum class ThemeMode(val label: String) {
    DARK("AMOLED Dark"),
    LIGHT("Frost Light")
}

enum class VpnMode(val label: String, val subtitle: String) {
    DNS_SHIELD(
        "DNS Shield",
        "Encrypted DoH + malware/ad/tracker blocking & query log for all apps"
    ),
    APP_FIREWALL(
        "App Firewall",
        "Zero-leak internet blackhole for blocked apps with packet & TLS SNI log"
    )
}

enum class DnsResolver(
    val id: String,
    val displayName: String,
    val ip: String,
    val dohUrl: String,
    val dohJsonUrl: String,
    val tag: String
) {
    CLOUDFLARE_SEC(
        "cf_sec",
        "Cloudflare Security",
        "1.1.1.2",
        "https://security.cloudflare-dns.com/dns-query",
        "https://security.cloudflare-dns.com/dns-query",
        "Malware Blocking"
    ),
    QUAD9(
        "quad9",
        "Quad9",
        "9.9.9.9",
        "https://dns.quad9.net/dns-query",
        "https://dns.quad9.net/dns-query",
        "Threat Intel"
    ),
    ADGUARD(
        "adguard",
        "AdGuard DNS",
        "94.140.14.14",
        "https://dns.adguard-dns.com/dns-query",
        "https://dns.adguard-dns.com/dns-query",
        "Ads + Trackers"
    ),
    MULLVAD(
        "mullvad",
        "Mullvad AdBlock",
        "194.242.2.4",
        "https://base.dns.mullvad.net/dns-query",
        "https://base.dns.mullvad.net/dns-query",
        "Zero-Log + Ads"
    ),
    CONTROLD(
        "controld",
        "Control D Malware",
        "76.76.2.1",
        "https://freedns.controld.com/p1",
        "https://freedns.controld.com/p1",
        "No-Log + Malware"
    ),
    CLOUDFLARE(
        "cf",
        "Cloudflare",
        "1.1.1.1",
        "https://cloudflare-dns.com/dns-query",
        "https://cloudflare-dns.com/dns-query",
        "Fastest"
    ),
    GOOGLE(
        "google",
        "Google DNS",
        "8.8.8.8",
        "https://dns.google/dns-query",
        "https://dns.google/resolve",
        "Reliable"
    );

    companion object {
        fun fromId(id: String?): DnsResolver = entries.firstOrNull { it.id == id } ?: CLOUDFLARE_SEC
    }
}

enum class BlockCategory(val label: String, val description: String) {
    MALWARE("Malware & Phishing", "Known malicious, scam, and cryptomining domains"),
    ADS("Ads & Popups", "Ad networks, banner exchanges, and popup scripts"),
    TRACKERS("Trackers & Analytics", "Cross-app behavioral trackers and pixels"),
    TELEMETRY("Device Telemetry", "Background diagnostic and usage beacons")
}

enum class RuleSource {
    CUSTOM_ALLOW,
    CUSTOM_BLOCK,
    BUILTIN_MALWARE,
    BUILTIN_ADS,
    BUILTIN_TRACKERS,
    BUILTIN_TELEMETRY,
    COMMUNITY,
    ALLOWED
}

enum class TrafficType {
    DNS,
    FIREWALL
}

data class TrafficLogEntry(
    val id: Long,
    val timestampMs: Long,
    val type: TrafficType,
    val target: String,
    val queryTypeOrProto: String,
    val blocked: Boolean,
    val reason: String,
    val source: RuleSource,
    val latencyMs: Long = 0,
    val detail: String = ""
)

data class TrafficStats(
    val totalQueries: Long = 0,
    val blockedCount: Long = 0,
    val firewallBlockedPackets: Long = 0,
    val allowedCount: Long = 0,
    val cumulativeQueries: Long = 0,
    val cumulativeBlocked: Long = 0,
    val topBlockedDomains: List<Pair<String, Long>> = emptyList()
)

enum class RiskLevel {
    SAFE,
    INFO,
    WARNING,
    CRITICAL
}

data class SecurityFinding(
    val title: String,
    val description: String,
    val level: RiskLevel,
    val recommendation: String = ""
)

data class NearbyAp(
    val ssid: String,
    val bssid: String,
    val rssi: Int,
    val frequencyMhz: Int,
    val channel: Int = 0,
    val securityLabel: String,
    val level: RiskLevel,
    val isCurrent: Boolean = false,
    val suspectedEvilTwin: Boolean = false,
    val twinReason: String = ""
)

data class WifiAuditReport(
    val timestampMs: Long = 0L,
    val connected: Boolean = false,
    val locationPermissionGranted: Boolean = false,
    val ssid: String = "Unknown",
    val bssid: String = "Restricted",
    val securityType: String = "Unknown",
    val securityLevel: RiskLevel = RiskLevel.INFO,
    val wifiStandard: String = "Unknown",
    val frequencyMhz: Int = 0,
    val band: String = "—",
    val rssi: Int = 0,
    val linkSpeedMbps: Int = 0,
    val ipAddress: String = "—",
    val prefixLength: Int = 0,
    val gatewayIp: String = "—",
    val dnsServers: List<String> = emptyList(),
    val httpProxy: String? = null,
    val privateDnsMode: String = "Unknown",
    val isCaptivePortal: Boolean = false,
    val isValidated: Boolean = false,
    val isMetered: Boolean = false,
    val gatewayLatencyMs: Double? = null,
    val gatewayJitterMs: Double? = null,
    val dnsHijackSuspected: Boolean = false,
    val dnsHijackDetail: String = "Not tested",
    val evilTwinDetected: Boolean = false,
    val safetyScore: Int = 0,
    val findings: List<SecurityFinding> = emptyList(),
    val nearbyAps: List<NearbyAp> = emptyList()
)

data class OpenPortResult(
    val port: Int,
    val service: String,
    val risk: RiskLevel,
    val advice: String,
    val banner: String = ""
)

data class LanDevice(
    val ip: String,
    val hostname: String,
    val deviceHint: String,
    val isGateway: Boolean = false,
    val isSelf: Boolean = false,
    val isTrusted: Boolean = false,
    val isNewUnknown: Boolean = false,
    val latencyMs: Long = -1,
    val openPorts: List<OpenPortResult> = emptyList(),
    val customLabel: String = ""
)

data class ScanHistoryEntry(
    val id: Long,
    val timestampMs: Long,
    val kind: String, // "WIFI" or "LAN"
    val target: String,
    val summary: String,
    val scoreOrCount: Int,
    val flagged: Boolean
)

data class InstalledAppInfo(
    val packageName: String,
    val appName: String,
    val isSystem: Boolean,
    val blocked: Boolean,
    val icon: Drawable? = null
)

data class CertSummary(
    val subject: String,
    val issuer: String,
    val validFrom: Long,
    val validTo: Long,
    val daysRemaining: Long,
    val sans: List<String>,
    val serialHex: String,
    val sha256Fingerprint: String,
    val signatureAlgorithm: String,
    val keyInfo: String,
    val isSelfSigned: Boolean
)

data class TlsInspectionReport(
    val host: String,
    val port: Int,
    val success: Boolean,
    val error: String = "",
    val protocol: String = "",
    val cipherSuite: String = "",
    val hostnameVerified: Boolean = false,
    val chainTrusted: Boolean = false,
    val grade: String = "?",
    val certificates: List<CertSummary> = emptyList(),
    val warnings: List<SecurityFinding> = emptyList()
)

data class PingSample(
    val seq: Int,
    val success: Boolean,
    val rttMs: Double,
    val method: String
)

data class PingReport(
    val host: String,
    val samples: List<PingSample> = emptyList(),
    val transmitted: Int = 0,
    val received: Int = 0,
    val lossPercent: Double = 0.0,
    val minMs: Double = 0.0,
    val avgMs: Double = 0.0,
    val maxMs: Double = 0.0,
    val jitterMs: Double = 0.0
)

data class TracerouteHop(
    val hop: Int,
    val ip: String,
    val rttMs: Double?,
    val reachedTarget: Boolean = false
)

data class TracerouteReport(
    val host: String,
    val hops: List<TracerouteHop> = emptyList(),
    val completed: Boolean = false,
    val error: String = ""
)

data class SpeedTestReport(
    val running: Boolean = false,
    val success: Boolean = false,
    val downloadMbps: Double = 0.0,
    val latencyMs: Double = 0.0,
    val bytesDownloaded: Long = 0L,
    val durationMs: Long = 0L,
    val serverLabel: String = "Cloudflare Edge",
    val progress: Float = 0f,
    val error: String = ""
)

data class WhoisReport(
    val query: String,
    val success: Boolean,
    val registrar: String = "",
    val status: List<String> = emptyList(),
    val created: String = "",
    val updated: String = "",
    val expires: String = "",
    val nameservers: List<String> = emptyList(),
    val error: String = ""
)

data class DnsCompareEntry(
    val resolverName: String,
    val method: String,
    val answers: List<String>,
    val latencyMs: Long,
    val error: String = ""
)

data class DnsCompareReport(
    val domain: String,
    val entries: List<DnsCompareEntry>,
    val consistent: Boolean,
    val summary: String
)

data class HeaderCheckItem(
    val header: String,
    val value: String?,
    val status: RiskLevel,
    val note: String
)

data class PublicIpReport(
    val success: Boolean,
    val ip: String = "",
    val country: String = "",
    val region: String = "",
    val city: String = "",
    val isp: String = "",
    val asn: String = "",
    val systemDns: List<String> = emptyList(),
    val privateDnsMode: String = "",
    val leakSummary: String = "",
    val leakLevel: RiskLevel = RiskLevel.INFO,
    val error: String = ""
)

data class HeaderAuditReport(
    val url: String,
    val statusCode: Int = 0,
    val finalUrl: String = "",
    val items: List<HeaderCheckItem> = emptyList(),
    val score: Int = 0,
    val error: String = ""
)

data class VpnRuntimeStatus(
    val running: Boolean = false,
    val mode: VpnMode = VpnMode.DNS_SHIELD,
    val activeResolver: DnsResolver = DnsResolver.CLOUDFLARE_SEC,
    val dohEnabled: Boolean = true,
    val blockedAppsCount: Int = 0,
    val startedAtMs: Long = 0L,
    val lastError: String? = null
)
