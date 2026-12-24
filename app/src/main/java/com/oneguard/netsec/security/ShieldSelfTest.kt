package com.oneguard.netsec.security

import android.content.Context
import android.os.PowerManager
import android.provider.Settings
import com.oneguard.netsec.data.BlocklistEngine
import com.oneguard.netsec.data.DnsResolver
import com.oneguard.netsec.data.GuardPreferences
import com.oneguard.netsec.data.RiskLevel
import com.oneguard.netsec.data.SelfTestCheckItem
import com.oneguard.netsec.data.ShieldSelfTestReport
import com.oneguard.netsec.vpn.DoHClient
import com.oneguard.netsec.vpn.DoTClient
import com.oneguard.netsec.vpn.GuardVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * End-to-end live Shield Self-Verification Test grading your active protection (A+ to F).
 */
class ShieldSelfTest(
    private val context: Context,
    private val prefs: GuardPreferences,
    private val blocklistEngine: BlocklistEngine
) {
    suspend fun run(): ShieldSelfTestReport = withContext(Dispatchers.IO) {
        val checks = mutableListOf<SelfTestCheckItem>()
        var score = 0

        val vpn = GuardVpnService.status.value
        if (vpn.running) {
            score += 25
            checks.add(SelfTestCheckItem("Local VPN Shield", true, "Active in ${vpn.mode.label} mode.", RiskLevel.SAFE))
        } else {
            checks.add(SelfTestCheckItem("Local VPN Shield", false, "Paused — tap Enable Shield on Dashboard.", RiskLevel.CRITICAL))
        }

        val adHit = blocklistEngine.evaluate("doubleclick.net").blocked
        val mwHit = blocklistEngine.evaluate("coinhive.com").blocked
        if (adHit && mwHit) {
            score += 20
            checks.add(SelfTestCheckItem("Ad & Malware Sinkhole", true, "Test domains (doubleclick.net, coinhive.com) blocked.", RiskLevel.SAFE))
        } else {
            checks.add(SelfTestCheckItem("Ad & Malware Sinkhole", false, "Enable Ads & Malware categories in AdBlock tab.", RiskLevel.WARNING))
        }

        val (dohIps, dohMs) = DoHClient.queryDohJson(prefs.dnsResolver, "example.com", "A")
        if (dohIps.isNotEmpty()) {
            score += 20
            checks.add(SelfTestCheckItem("DoH Encrypted DNS (${prefs.dnsResolver.displayName})", true, "Resolved via HTTPS in ${dohMs}ms.", RiskLevel.SAFE))
        } else {
            checks.add(SelfTestCheckItem("DoH Encrypted DNS", false, "Resolver unreachable — try Cloudflare or Quad9.", RiskLevel.WARNING))
        }

        val dotOk = DoTClient.probePort853(DnsResolver.CLOUDFLARE_SEC.ip, 2200) ||
            DoTClient.probePort853(DnsResolver.QUAD9.ip, 2200)
        if (dotOk) {
            score += 15
            checks.add(SelfTestCheckItem("DoT Fallback (Port 853)", true, "Encrypted DNS-over-TLS reachable.", RiskLevel.SAFE))
        } else {
            checks.add(SelfTestCheckItem("DoT Fallback (Port 853)", false, "Port 853 filtered by ISP/Wi-Fi (DoH still works).", RiskLevel.INFO))
        }

        val privateDns = try {
            Settings.Global.getString(context.contentResolver, "private_dns_mode") ?: "opportunistic"
        } catch (_: Exception) { "unknown" }
        if (privateDns == "hostname" || prefs.dohEnabled) {
            score += 10
            checks.add(SelfTestCheckItem("DNS Leak Protection", true, "DoH=${prefs.dohEnabled}, ColorOS Private DNS=$privateDns.", RiskLevel.SAFE))
        } else {
            checks.add(SelfTestCheckItem("DNS Leak Protection", false, "Enable DoH or ColorOS Private DNS.", RiskLevel.WARNING))
        }

        val pm = context.getSystemService(PowerManager::class.java)
        val unrestricted = pm?.isIgnoringBatteryOptimizations(context.packageName) == true
        if (unrestricted) {
            score += 10
            checks.add(SelfTestCheckItem("ColorOS Keep-Alive", true, "Battery optimization disabled.", RiskLevel.SAFE))
        } else {
            checks.add(SelfTestCheckItem("ColorOS Keep-Alive", false, "Allow unrestricted battery to stop ColorOS killing VPN.", RiskLevel.WARNING))
        }

        val grade = when {
            score >= 95 -> "A+"
            score >= 85 -> "A"
            score >= 70 -> "B"
            score >= 55 -> "C"
            score >= 40 -> "D"
            else -> "F"
        }
        ShieldSelfTestReport(System.currentTimeMillis(), score.coerceIn(0, 100), grade, checks)
    }
}
