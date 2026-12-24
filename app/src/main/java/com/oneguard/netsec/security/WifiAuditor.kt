package com.oneguard.netsec.security

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.ScanResult
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.provider.Settings
import androidx.core.content.ContextCompat
import com.oneguard.netsec.data.DnsResolver
import com.oneguard.netsec.data.GuardPreferences
import com.oneguard.netsec.data.NearbyAp
import com.oneguard.netsec.data.RiskLevel
import com.oneguard.netsec.data.SecurityFinding
import com.oneguard.netsec.data.WifiAuditReport
import com.oneguard.netsec.util.NetUtils
import com.oneguard.netsec.vpn.DoHClient
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import kotlin.math.abs

class WifiAuditor(
    private val context: Context,
    private val prefs: GuardPreferences
) {

    fun hasLocationPermission(): Boolean {
        val fine = ContextCompat.checkSelfPermission(
            context, Manifest.permission.ACCESS_FINE_LOCATION
        ) == PackageManager.PERMISSION_GRANTED
        return fine
    }

    @SuppressLint("MissingPermission")
    suspend fun runAudit(triggerScan: Boolean = true): WifiAuditReport =
        withContext(Dispatchers.IO) {
            val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val wifiManager = context.applicationContext
                .getSystemService(Context.WIFI_SERVICE) as WifiManager

            val activeNetwork = cm.activeNetwork
            val caps = activeNetwork?.let { cm.getNetworkCapabilities(it) }
            val linkProps = activeNetwork?.let { cm.getLinkProperties(it) }

            val isWifi = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
            val hasLoc = hasLocationPermission()
            val privateDnsMode = readPrivateDnsMode()

            if (!isWifi || linkProps == null) {
                return@withContext WifiAuditReport(
                    timestampMs = System.currentTimeMillis(),
                    connected = false,
                    locationPermissionGranted = hasLoc,
                    privateDnsMode = privateDnsMode,
                    safetyScore = if (privateDnsMode == "hostname") 70 else 55,
                    findings = listOf(
                        SecurityFinding(
                            title = "Not connected to Wi-Fi",
                            description = "Connect your OnePlus 11 to a Wi-Fi network to audit encryption, nearby rogue APs, and gateway health.",
                            level = RiskLevel.INFO,
                            recommendation = "Mobile data is generally less exposed to local Evil Twin attacks, but DNS Shield still protects your queries."
                        )
                    )
                )
            }

            // Network IP, prefix, gateway, DNS, proxy
            val ipv4Link = linkProps.linkAddresses.firstOrNull { it.address is Inet4Address }
            val ipAddr = ipv4Link?.address?.hostAddress ?: "—"
            val prefixLen = ipv4Link?.prefixLength ?: 0
            val gatewayIp = linkProps.routes.firstOrNull {
                it.isDefaultRoute && it.gateway is Inet4Address
            }?.gateway?.hostAddress ?: "—"
            val dnsServers = linkProps.dnsServers.mapNotNull { it.hostAddress }
            val httpProxy = linkProps.httpProxy?.let { "${it.host}:${it.port}" }
            val isCaptive = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)
            val isValidated = caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            val isMetered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)

            // WifiInfo (prefer NetworkCapabilities.transportInfo on API 29+)
            val wifiInfo: WifiInfo? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
                caps.transportInfo is WifiInfo
            ) {
                caps.transportInfo as WifiInfo
            } else {
                @Suppress("DEPRECATION")
                wifiManager.connectionInfo
            }

            val rawSsid = wifiInfo?.ssid?.trim('"') ?: ""
            val ssid = if (rawSsid.isBlank() || rawSsid.equals("<unknown ssid>", ignoreCase = true)) {
                if (hasLoc) "Hidden / Unknown" else "Grant Location to view"
            } else rawSsid

            val bssid = wifiInfo?.bssid?.takeIf {
                it.isNotBlank() && it != "02:00:00:00:00:00"
            } ?: if (hasLoc) "Unavailable" else "Restricted"

            val freq = wifiInfo?.frequency ?: 0
            val rssi = wifiInfo?.rssi ?: -100
            val linkSpeed = wifiInfo?.linkSpeed ?: 0
            val band = when {
                freq in 2400..2500 -> "2.4 GHz"
                freq in 4900..5925 -> "5 GHz"
                freq in 5926..7125 -> "6 GHz"
                else -> "—"
            }
            val wifiStandard = mapWifiStandard(wifiInfo)
            val (secLabel, secLevel) = mapCurrentSecurity(wifiInfo)

            // Trigger scan if allowed
            if (triggerScan && hasLoc) {
                try {
                    @Suppress("DEPRECATION")
                    wifiManager.startScan()
                } catch (_: Exception) {
                    // Android throttles scans to 4 per 2 min; cached results still work
                }
            }

            val rawResults: List<ScanResult> = if (hasLoc) {
                try {
                    wifiManager.scanResults ?: emptyList()
                } catch (_: Exception) {
                    emptyList()
                }
            } else {
                emptyList()
            }

            // Build nearby AP list & detect Evil Twin clones
            val knownFingerprints = prefs.getKnownWifiFingerprints()
            val scanWithSsid = rawResults.map { it to readScanSsid(it) }
            val scanBySsid = scanWithSsid
                .filter { it.second.isNotBlank() }
                .groupBy({ it.second }, { it.first })

            val nearbyAps = scanWithSsid
                .filter { (sr, apSsid) -> apSsid.isNotBlank() || sr.BSSID == bssid }
                .sortedByDescending { it.first.level }
                .take(30)
                .map { (sr, apSsid) ->
                    val (apSec, apLevel) = parseCapabilitiesSecurity(sr.capabilities)
                    val isCurrent = sr.BSSID.equals(bssid, ignoreCase = true)
                    var twin = false
                    var twinReason = ""

                    val siblings = scanBySsid[apSsid].orEmpty()
                    if (siblings.size > 1) {
                        val secLevels = siblings.map { parseCapabilitiesSecurity(it.capabilities).second }.toSet()
                        if (RiskLevel.CRITICAL in secLevels &&
                            (RiskLevel.SAFE in secLevels || RiskLevel.INFO in secLevels)
                        ) {
                            twin = true
                            twinReason = "Same SSID broadcast with mixed open/encrypted security"
                        }
                    }

                    val known = knownFingerprints[apSsid]
                    if (known != null && sr.BSSID.isNotBlank() &&
                        known.second.isNotBlank() &&
                        isDowngradedSecurity(known.second, apSec)
                    ) {
                        twin = true
                        twinReason = "Security downgraded vs saved network (${known.second} → $apSec)"
                    }

                    NearbyAp(
                        ssid = apSsid.ifBlank { "<Hidden>" },
                        bssid = sr.BSSID ?: "",
                        rssi = sr.level,
                        frequencyMhz = sr.frequency,
                        channel = frequencyToChannel(sr.frequency),
                        securityLabel = apSec,
                        level = apLevel,
                        isCurrent = isCurrent,
                        suspectedEvilTwin = twin,
                        twinReason = twinReason
                    )
                }

            val currentSsidSiblings = nearbyAps.filter { it.ssid == ssid }
            var evilTwinDetected = currentSsidSiblings.any { it.suspectedEvilTwin }
            val evilTwinMessages = mutableListOf<String>()

            if (hasLoc && ssid != "Hidden / Unknown" && bssid != "Unavailable" && bssid != "Restricted") {
                val known = knownFingerprints[ssid]
                if (known != null && bssid !in known.first && known.second.isNotBlank()) {
                    if (isDowngradedSecurity(known.second, secLabel)) {
                        evilTwinDetected = true
                        evilTwinMessages.add(
                            "Security for \"$ssid\" dropped from ${known.second} to $secLabel on a new AP ($bssid)."
                        )
                    }
                }
                // Save fingerprint safely if encryption is WPA2/WPA3/EAP
                if (secLevel == RiskLevel.SAFE || secLevel == RiskLevel.INFO) {
                    prefs.recordWifiFingerprint(ssid, bssid, secLabel)
                }
            }

            // Gateway latency & jitter heuristic (ARP-spoof / relay congestion clue)
            val (gwAvg, gwJitter) = measureGatewayLatency(gatewayIp)

            // DNS hijack probe: compare system DNS vs encrypted DoH
            val (dnsHijack, dnsDetail) = probeDnsHijack()

            // Compile findings & compute safety score
            val findings = mutableListOf<SecurityFinding>()
            var score = 100

            when (secLevel) {
                RiskLevel.CRITICAL -> {
                    score -= 40
                    findings.add(
                        SecurityFinding(
                            title = "Weak or Open Wi-Fi Encryption ($secLabel)",
                            description = "Traffic on this network can be intercepted or spoofed by nearby attackers.",
                            level = RiskLevel.CRITICAL,
                            recommendation = "Enable OneGuard DNS Shield immediately and avoid banking or sensitive logins."
                        )
                    )
                }
                RiskLevel.WARNING -> {
                    score -= 20
                    findings.add(
                        SecurityFinding(
                            title = "Legacy / Transitional Security ($secLabel)",
                            description = "This network may allow older encryption ciphers.",
                            level = RiskLevel.WARNING,
                            recommendation = "Upgrade your router to WPA3-SAE if you control this network."
                        )
                    )
                }
                RiskLevel.INFO -> {
                    if (secLabel == "Unknown" && !hasLoc) {
                        score -= 5
                        findings.add(
                            SecurityFinding(
                                title = "Wi-Fi identity restricted by Android",
                                description = "Grant Location permission so OneGuard can read SSID, BSSID, and scan for Evil Twin access points.",
                                level = RiskLevel.INFO,
                                recommendation = "Tap \"Grant Location\" above to unlock full rogue-AP auditing."
                            )
                        )
                    } else {
                        findings.add(
                            SecurityFinding(
                                title = "Encrypted Wi-Fi ($secLabel)",
                                description = "Connection uses modern wireless encryption.",
                                level = RiskLevel.SAFE
                            )
                        )
                    }
                }
                RiskLevel.SAFE -> {
                    findings.add(
                        SecurityFinding(
                            title = "Strong Wi-Fi Encryption ($secLabel)",
                            description = "Protected against offline dictionary attacks and passive eavesdropping.",
                            level = RiskLevel.SAFE
                        )
                    )
                }
            }

            if (evilTwinDetected) {
                score -= 35
                findings.add(
                    SecurityFinding(
                        title = "Possible Evil Twin / Rogue AP Detected",
                        description = evilTwinMessages.firstOrNull()
                            ?: "Multiple access points are broadcasting the same SSID with conflicting security modes.",
                        level = RiskLevel.CRITICAL,
                        recommendation = "Disconnect immediately if you don't recognize this access point."
                    )
                )
            }

            if (dnsHijack) {
                score -= 30
                findings.add(
                    SecurityFinding(
                        title = "DNS Hijack / Tampering Suspected",
                        description = dnsDetail,
                        level = RiskLevel.CRITICAL,
                        recommendation = "Enable OneGuard DNS Shield with DoH to bypass compromised network DNS."
                    )
                )
            } else {
                findings.add(
                    SecurityFinding(
                        title = "DNS Integrity Check Passed",
                        description = dnsDetail,
                        level = RiskLevel.SAFE
                    )
                )
            }

            if (httpProxy != null) {
                score -= 20
                findings.add(
                    SecurityFinding(
                        title = "Active HTTP Proxy ($httpProxy)",
                        description = "Web traffic on this Wi-Fi is configured to route through a proxy server.",
                        level = RiskLevel.WARNING,
                        recommendation = "Verify you intentionally set this proxy in ColorOS Wi-Fi settings."
                    )
                )
            }

            if (isCaptive) {
                score -= 15
                findings.add(
                    SecurityFinding(
                        title = "Captive Portal Detected",
                        description = "Public Wi-Fi login portals intercept HTTP/DNS requests before granting access.",
                        level = RiskLevel.WARNING,
                        recommendation = "Complete sign-in first, then enable OneGuard DNS Shield."
                    )
                )
            }

            if (privateDnsMode == "off") {
                score -= 10
                findings.add(
                    SecurityFinding(
                        title = "Android Private DNS is Off",
                        description = "ColorOS system DNS uses unencrypted UDP unless OneGuard DNS Shield is active.",
                        level = RiskLevel.WARNING,
                        recommendation = "Enable OneGuard DoH or set ColorOS Private DNS to Automatic / dns.quad9.net."
                    )
                )
            } else if (privateDnsMode == "hostname") {
                findings.add(
                    SecurityFinding(
                        title = "System Private DNS Active",
                        description = "ColorOS Private DNS-over-TLS is configured.",
                        level = RiskLevel.SAFE
                    )
                )
            }

            if (gwJitter != null && gwJitter > 40.0) {
                score -= 8
                findings.add(
                    SecurityFinding(
                        title = "High Gateway Latency Jitter (${"%.1f".format(gwJitter)} ms)",
                        description = "Unstable router RTT can indicate wireless congestion or an inline relay/spoofed gateway.",
                        level = RiskLevel.WARNING,
                        recommendation = "Re-run the audit after moving closer to the router. (Direct ARP table reads are blocked on non-root Android 10+.)"
                    )
                )
            }

            WifiAuditReport(
                timestampMs = System.currentTimeMillis(),
                connected = true,
                locationPermissionGranted = hasLoc,
                ssid = ssid,
                bssid = bssid,
                securityType = secLabel,
                securityLevel = secLevel,
                wifiStandard = wifiStandard,
                frequencyMhz = freq,
                band = band,
                rssi = rssi,
                linkSpeedMbps = linkSpeed,
                ipAddress = ipAddr,
                prefixLength = prefixLen,
                gatewayIp = gatewayIp,
                dnsServers = dnsServers,
                httpProxy = httpProxy,
                privateDnsMode = privateDnsMode,
                isCaptivePortal = isCaptive,
                isValidated = isValidated,
                isMetered = isMetered,
                gatewayLatencyMs = gwAvg,
                gatewayJitterMs = gwJitter,
                dnsHijackSuspected = dnsHijack,
                dnsHijackDetail = dnsDetail,
                evilTwinDetected = evilTwinDetected,
                safetyScore = score.coerceIn(0, 100),
                findings = findings,
                nearbyAps = nearbyAps
            )
        }

    private fun readPrivateDnsMode(): String {
        return try {
            Settings.Global.getString(context.contentResolver, "private_dns_mode") ?: "opportunistic"
        } catch (_: Exception) {
            "unknown"
        }
    }

    private fun mapWifiStandard(info: WifiInfo?): String {
        if (info == null) return "Unknown"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            return when (info.wifiStandard) {
                ScanResult.WIFI_STANDARD_11BE -> "Wi-Fi 7 (802.11be)"
                ScanResult.WIFI_STANDARD_11AX -> "Wi-Fi 6 (802.11ax)"
                ScanResult.WIFI_STANDARD_11AC -> "Wi-Fi 5 (802.11ac)"
                ScanResult.WIFI_STANDARD_11N -> "Wi-Fi 4 (802.11n)"
                ScanResult.WIFI_STANDARD_LEGACY -> "Legacy (a/b/g)"
                else -> "Unknown"
            }
        }
        return if (info.frequency >= 5000) "5 GHz (ac/n)" else "2.4 GHz (n/g)"
    }

    private fun mapCurrentSecurity(info: WifiInfo?): Pair<String, RiskLevel> {
        if (info == null) return "Unknown" to RiskLevel.INFO
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            return when (info.currentSecurityType) {
                WifiInfo.SECURITY_TYPE_SAE -> "WPA3-SAE" to RiskLevel.SAFE
                WifiInfo.SECURITY_TYPE_EAP_WPA3_ENTERPRISE,
                WifiInfo.SECURITY_TYPE_EAP_WPA3_ENTERPRISE_192_BIT -> "WPA3-Enterprise" to RiskLevel.SAFE
                WifiInfo.SECURITY_TYPE_OWE -> "Enhanced Open (OWE)" to RiskLevel.INFO
                WifiInfo.SECURITY_TYPE_PSK -> "WPA2-PSK" to RiskLevel.INFO
                WifiInfo.SECURITY_TYPE_EAP -> "WPA2-Enterprise" to RiskLevel.SAFE
                WifiInfo.SECURITY_TYPE_WAPI_PSK,
                WifiInfo.SECURITY_TYPE_WAPI_CERT -> "WAPI" to RiskLevel.INFO
                WifiInfo.SECURITY_TYPE_WEP -> "WEP (Broken)" to RiskLevel.CRITICAL
                WifiInfo.SECURITY_TYPE_OPEN -> "Open (Unencrypted)" to RiskLevel.CRITICAL
                WifiInfo.SECURITY_TYPE_PASSPOINT_R1_R2,
                WifiInfo.SECURITY_TYPE_PASSPOINT_R3 -> "Passpoint" to RiskLevel.SAFE
                else -> "Unknown" to RiskLevel.INFO
            }
        }
        return "WPA2/WPA3 (API<31)" to RiskLevel.INFO
    }

    private fun parseCapabilitiesSecurity(caps: String): Pair<String, RiskLevel> {
        val c = caps.uppercase()
        return when {
            "SAE" in c -> "WPA3" to RiskLevel.SAFE
            "WPA3" in c -> "WPA3" to RiskLevel.SAFE
            "EAP" in c -> "WPA-EAP" to RiskLevel.SAFE
            "WPA2" in c -> "WPA2" to RiskLevel.INFO
            "PSK" in c || "WPA" in c -> "WPA" to RiskLevel.WARNING
            "WEP" in c -> "WEP" to RiskLevel.CRITICAL
            "OWE" in c -> "OWE" to RiskLevel.INFO
            else -> "Open" to RiskLevel.CRITICAL
        }
    }

    private fun isDowngradedSecurity(saved: String, current: String): Boolean {
        fun rank(s: String): Int = when {
            s.contains("WPA3", true) -> 4
            s.contains("Enterprise", true) || s.contains("EAP", true) -> 4
            s.contains("WPA2", true) -> 3
            s.contains("OWE", true) -> 2
            s.contains("WPA", true) -> 2
            s.contains("WEP", true) -> 1
            s.contains("Open", true) -> 0
            else -> 3
        }
        return rank(current) < rank(saved)
    }

    private fun measureGatewayLatency(gatewayIp: String): Pair<Double?, Double?> {
        if (gatewayIp == "—" || !NetUtils.isPrivateIpv4(gatewayIp)) return null to null
        val rtts = mutableListOf<Double>()
        repeat(4) {
            val start = System.nanoTime()
            val ok = try {
                val addr = InetAddress.getByName(gatewayIp)
                addr.isReachable(450) || tcpProbe(gatewayIp, 80, 300) || tcpProbe(gatewayIp, 53, 300)
            } catch (_: Exception) {
                false
            }
            if (ok) {
                val ms = (System.nanoTime() - start) / 1_000_000.0
                rtts.add(ms)
            }
        }
        if (rtts.isEmpty()) return null to null
        val avg = rtts.average()
        val jitter = if (rtts.size > 1) {
            rtts.zipWithNext { a, b -> abs(b - a) }.average()
        } else 0.0
        return avg to jitter
    }

    private fun tcpProbe(ip: String, port: Int, timeoutMs: Int): Boolean {
        return try {
            Socket().use { s ->
                s.connect(InetSocketAddress(ip, port), timeoutMs)
                true
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun probeDnsHijack(): Pair<Boolean, String> {
        val canary = "example.com"
        return try {
            val sysIps = InetAddress.getAllByName(canary)
                .filterIsInstance<Inet4Address>()
                .mapNotNull { it.hostAddress }
                .toSet()

            val (dohIpsList, _) = DoHClient.queryDohJson(DnsResolver.CLOUDFLARE, canary, "A")
            val dohIps = dohIpsList.toSet()

            if (sysIps.isEmpty()) {
                return false to "System DNS returned no IPv4 records for canary probe"
            }

            // Bogon/private IP returned for a public canary domain is a classic hijack/captive signal
            val bogon = sysIps.firstOrNull { NetUtils.isBogonOrNonRoutable(it) }
            if (bogon != null) {
                return true to "Canary $canary resolved to private/bogon IP $bogon instead of a public server."
            }

            if (dohIps.isEmpty()) {
                return false to "System DNS OK ($sysIps); DoH reference unreachable (offline or filtered)."
            }

            val overlap = sysIps.intersect(dohIps)
            if (overlap.isNotEmpty()) {
                false to "System DNS matches Cloudflare DoH (${overlap.first()})."
            } else {
                // Anycast CDNs can return different IPs; check /16 prefix similarity before crying hijack
                val sysPrefixes = sysIps.map { it.substringBeforeLast('.') }.toSet()
                val dohPrefixes = dohIps.map { it.substringBeforeLast('.') }.toSet()
                if (sysPrefixes.intersect(dohPrefixes).isNotEmpty()) {
                    false to "System DNS and DoH agree on same CDN block ($sysIps)."
                } else {
                    true to "System DNS ($sysIps) differs completely from DoH ($dohIps)."
                }
            }
        } catch (e: Exception) {
            false to "DNS probe inconclusive: ${e.message ?: "offline"}"
        }
    }

    private fun readScanSsid(sr: ScanResult): String {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            sr.wifiSsid?.toString()?.trim('"') ?: ""
        } else {
            @Suppress("DEPRECATION")
            sr.SSID ?: ""
        }
    }

    companion object {
        fun frequencyToChannel(freqMhz: Int): Int = when {
            freqMhz == 2484 -> 14
            freqMhz in 2412..2472 -> (freqMhz - 2407) / 5
            freqMhz in 5170..5825 -> (freqMhz - 5000) / 5
            freqMhz in 5955..7115 -> (freqMhz - 5950) / 5
            else -> 0
        }

        fun recommendBest24GhzChannel(aps: List<NearbyAp>): Int {
            val candidates = listOf(1, 6, 11)
            return candidates.minByOrNull { ch ->
                aps.filter { it.frequencyMhz in 2400..2500 && it.channel > 0 }
                    .sumOf { ap ->
                        val dist = kotlin.math.abs(ap.channel - ch)
                        if (dist <= 4) {
                            val weight = (5 - dist)
                            val power = (ap.rssi + 100).coerceAtLeast(1)
                            weight * power
                        } else 0
                    }
            } ?: 1
        }

        fun recommendBest5GhzChannel(aps: List<NearbyAp>): Int {
            val candidates = listOf(36, 40, 44, 48, 149, 153, 157, 161)
            return candidates.minByOrNull { ch ->
                aps.filter { it.frequencyMhz in 4900..5925 && it.channel > 0 }
                    .sumOf { ap ->
                        val dist = kotlin.math.abs(ap.channel - ch)
                        if (dist <= 4) {
                            val power = (ap.rssi + 100).coerceAtLeast(1)
                            power
                        } else 0
                    }
            } ?: 36
        }

        /** Returns interference score (0 = empty, 100 = heavily congested) for non-overlapping 2.4 GHz channels 1, 6, 11. */
        fun channelScores24Ghz(aps: List<NearbyAp>): List<Triple<Int, Int, Int>> {
            val bandAps = aps.filter { it.frequencyMhz in 2400..2500 && it.channel > 0 }
            val candidates = listOf(1, 6, 11)
            val raw = candidates.map { ch ->
                val score = bandAps.sumOf { ap ->
                    val dist = kotlin.math.abs(ap.channel - ch)
                    if (dist <= 4) (5 - dist) * (ap.rssi + 100).coerceAtLeast(1) else 0
                }
                val overlappingCount = bandAps.count { kotlin.math.abs(it.channel - ch) <= 4 }
                Triple(ch, score, overlappingCount)
            }
            val maxScore = raw.maxOfOrNull { it.second }?.coerceAtLeast(1) ?: 1
            return raw.map { (ch, s, cnt) ->
                val pct = if (s == 0) 0 else ((s.toFloat() / maxScore) * 100f).toInt().coerceIn(8, 100)
                Triple(ch, pct, cnt)
            }
        }
    }
}
