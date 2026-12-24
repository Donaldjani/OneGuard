package com.oneguard.netsec.security

import com.oneguard.netsec.data.IdsAnomaly
import com.oneguard.netsec.data.LanDevice
import com.oneguard.netsec.data.PrivacyScorecard
import com.oneguard.netsec.data.ShieldSelfTestReport
import com.oneguard.netsec.data.TrafficStats
import com.oneguard.netsec.data.WifiAuditReport
import com.oneguard.netsec.util.NetUtils

object AuditReportExporter {

    fun buildHtmlReport(
        overallScore: Int,
        wifi: WifiAuditReport?,
        lanDevices: List<LanDevice>,
        stats: TrafficStats,
        privacy: PrivacyScorecard,
        anomalies: List<IdsAnomaly>,
        selfTest: ShieldSelfTestReport?
    ): String {
        fun esc(s: String) = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        val now = NetUtils.formatDateTime(System.currentTimeMillis())

        val wifiRows = if (wifi != null && wifi.connected) {
            """
            <p><b>SSID:</b> ${esc(wifi.ssid)} (${esc(wifi.securityType)}, ${esc(wifi.band)}, ${wifi.rssi} dBm)</p>
            <p><b>Score:</b> ${wifi.safetyScore}/100 | <b>Evil Twin:</b> ${wifi.evilTwinDetected} | <b>DNS Hijack:</b> ${wifi.dnsHijackSuspected}</p>
            <p><b>Gateway:</b> ${esc(wifi.gatewayIp)} | <b>Private DNS:</b> ${esc(wifi.privateDnsMode)}</p>
            """
        } else "<p>Not connected to Wi-Fi during export.</p>"

        val lanRows = lanDevices.joinToString("") { d ->
            "<tr><td>${esc(d.ip)}</td><td>${esc(d.customLabel.ifBlank { d.deviceHint })}</td><td>${if (d.isTrusted) "Trusted" else "Unknown"}</td><td>${d.openPorts.joinToString { "${it.port}/${it.service}" }.ifBlank { "—" }}</td></tr>"
        }

        val idsRows = anomalies.take(15).joinToString("") { a ->
            "<li><b>${esc(a.title)}</b> — ${esc(a.target)}: ${esc(a.detail)}</li>"
        }.ifBlank { "<li>No IDS anomalies detected.</li>" }

        val testHtml = if (selfTest != null) {
            "<p><b>Self-Test Grade:</b> ${esc(selfTest.grade)} (${selfTest.score}/100)</p>"
        } else "<p>Self-test not run yet.</p>"

        return """
            <!DOCTYPE html>
            <html>
            <head>
              <meta charset="utf-8"/>
              <title>OneGuard Security Audit Report</title>
              <style>
                body { font-family: -apple-system, BlinkMacSystemFont, sans-serif; background:#0b1018; color:#e2e8f0; padding:24px; line-height:1.5; }
                h1 { color:#00e699; } h2 { color:#22d3ee; border-bottom:1px solid #1f2e45; padding-bottom:4px; }
                .card { background:#111927; border:1px solid #1f2e45; border-radius:10px; padding:14px; margin-bottom:14px; }
                table { width:100%; border-collapse:collapse; font-size:13px; }
                th, td { border:1px solid #1f2e45; padding:6px; text-align:left; }
              </style>
            </head>
            <body>
              <h1>OneGuard Security Audit Report</h1>
              <p>Generated: $now | Device: OnePlus 11 (ColorOS) | Overall Score: <b>$overallScore/100</b></p>
              <div class="card"><h2>Shield &amp; Privacy Scorecard</h2>
                $testHtml
                <p><b>Privacy Score:</b> ${privacy.score}/100 | <b>Session Blocked:</b> ${stats.blockedCount} / ${stats.totalQueries} DNS queries</p>
                <p><b>Breakdown:</b> Ads ${privacy.adHits} · Trackers ${privacy.trackerHits} · Telemetry ${privacy.telemetryHits} · Malware ${privacy.malwareHits}</p>
              </div>
              <div class="card"><h2>Wi-Fi Security</h2>$wifiRows</div>
              <div class="card"><h2>LAN Devices (${lanDevices.size})</h2>
                <table><tr><th>IP</th><th>Device</th><th>Trust</th><th>Open Ports</th></tr>$lanRows</table>
              </div>
              <div class="card"><h2>IDS Anomalies</h2><ul>$idsRows</ul></div>
            </body>
            </html>
        """.trimIndent()
    }
}
