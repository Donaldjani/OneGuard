package com.oneguard.netsec.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.LocationOn
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.oneguard.netsec.data.NearbyAp
import com.oneguard.netsec.data.RiskLevel
import com.oneguard.netsec.data.ScanHistoryEntry
import com.oneguard.netsec.data.WifiAuditReport
import com.oneguard.netsec.security.WifiAuditor
import com.oneguard.netsec.ui.components.FindingRow
import com.oneguard.netsec.ui.components.GlassCard
import com.oneguard.netsec.ui.components.KeyValueRow
import com.oneguard.netsec.ui.components.RiskBadge
import com.oneguard.netsec.ui.components.ScoreArcGauge
import com.oneguard.netsec.ui.components.SectionHeader
import com.oneguard.netsec.ui.components.SegmentedTabs
import com.oneguard.netsec.ui.components.WifiChannelSpectrumChart
import com.oneguard.netsec.ui.components.riskColor
import com.oneguard.netsec.ui.theme.GuardColors
import com.oneguard.netsec.util.NetUtils

@Composable
fun WifiAuditScreen(
    report: WifiAuditReport?,
    scanning: Boolean,
    history: List<ScanHistoryEntry>,
    onRunAudit: () -> Unit,
    onRequestLocation: () -> Unit
) {
    var bandTab by remember { mutableIntStateOf(0) } // 0=2.4 GHz, 1=5 GHz
    val wifiHistory = remember(history) { history.filter { it.kind == "WIFI" }.take(6) }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .background(GuardColors.Background),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("Wi-Fi Auditor", color = GuardColors.TextPrimary, fontSize = 22.sp, fontWeight = FontWeight.ExtraBold)
                    Text("Encryption, best channel, spectrum, Evil Twin & DNS", color = GuardColors.TextSecondary, fontSize = 12.sp)
                }
                Button(
                    onClick = onRunAudit,
                    enabled = !scanning,
                    shape = RoundedCornerShape(12.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Info, contentColor = GuardColors.Background),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 8.dp)
                ) {
                    if (scanning) CircularProgressIndicator(modifier = Modifier.size(16.dp), color = GuardColors.Background, strokeWidth = 2.dp)
                    else Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(6.dp))
                    Text(if (scanning) "Auditing" else "Re-Audit", fontWeight = FontWeight.Bold, fontSize = 12.sp)
                }
            }
        }

        if (report != null && !report.locationPermissionGranted) {
            item {
                GlassCard(
                    borderColor = GuardColors.Info.copy(alpha = 0.5f),
                    containerColor = GuardColors.InfoBg.copy(alpha = 0.4f)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Rounded.LocationOn, contentDescription = null, tint = GuardColors.Info)
                        Spacer(Modifier.width(10.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Unlock Best Channel & Evil Twin Scan", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                            Text("Android requires Location permission to scan nearby routers and measure which Wi-Fi channel is least crowded.", color = GuardColors.TextSecondary, fontSize = 11.sp)
                        }
                    }
                    Spacer(Modifier.height(8.dp))
                    OutlinedButton(
                        onClick = onRequestLocation,
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, GuardColors.Info)
                    ) {
                        Text("Grant Location Permission", color = GuardColors.Info, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    }
                }
            }
        }

        // ALWAYS-VISIBLE Best Wi-Fi Channel Recommendation Card
        if (report != null) {
            val best24 = WifiAuditor.recommendBest24GhzChannel(report.nearbyAps)
            val best5 = WifiAuditor.recommendBest5GhzChannel(report.nearbyAps)
            val scores24 = WifiAuditor.channelScores24Ghz(report.nearbyAps)
            val currentCh = WifiAuditor.frequencyToChannel(report.frequencyMhz)
            val currentIs24 = report.frequencyMhz in 2400..2500

            item {
                GlassCard(borderColor = GuardColors.Safe.copy(alpha = 0.55f)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Rounded.CheckCircle, contentDescription = null, tint = GuardColors.Safe, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Best Wi-Fi Channels", color = GuardColors.TextPrimary, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                        }
                        if (currentCh > 0) {
                            RiskBadge("NOW: Ch $currentCh", RiskLevel.INFO)
                        }
                    }
                    Spacer(Modifier.height(10.dp))
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(12.dp))
                                .background(GuardColors.SafeBg.copy(alpha = 0.65f))
                                .padding(10.dp)
                        ) {
                            Column {
                                Text("2.4 GHz BEST", color = GuardColors.TextSecondary, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                                Text("Ch $best24", color = GuardColors.Safe, fontSize = 22.sp, fontWeight = FontWeight.ExtraBold)
                                Text(
                                    text = if (currentIs24 && currentCh > 0 && currentCh != best24) "Switch $currentCh → $best24" else "Least interference",
                                    color = GuardColors.TextMuted,
                                    fontSize = 10.sp
                                )
                            }
                        }
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(12.dp))
                                .background(GuardColors.InfoBg.copy(alpha = 0.65f))
                                .padding(10.dp)
                        ) {
                            Column {
                                Text("5 GHz BEST", color = GuardColors.TextSecondary, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                                Text("Ch $best5", color = GuardColors.Info, fontSize = 22.sp, fontWeight = FontWeight.ExtraBold)
                                Text(
                                    text = if (!currentIs24 && currentCh > 0 && currentCh != best5) "Switch $currentCh → $best5" else "Fastest / cleanest",
                                    color = GuardColors.TextMuted,
                                    fontSize = 10.sp
                                )
                            }
                        }
                    }

                    Spacer(Modifier.height(10.dp))
                    Text("2.4 GHz Congestion (Ch 1 vs 6 vs 11)", color = GuardColors.TextSecondary, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                    Spacer(Modifier.height(6.dp))
                    scores24.forEach { (ch, pct, count) ->
                        val isBest = ch == best24
                        val barColor = when {
                            pct <= 35 -> GuardColors.Safe
                            pct <= 70 -> GuardColors.Warning
                            else -> GuardColors.Critical
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(vertical = 3.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "Ch $ch" + if (isBest) " ★" else "",
                                color = if (isBest) GuardColors.Safe else GuardColors.TextPrimary,
                                fontSize = 11.sp,
                                fontWeight = if (isBest) FontWeight.Bold else FontWeight.Medium,
                                modifier = Modifier.width(50.dp)
                            )
                            Box(
                                modifier = Modifier
                                    .weight(1f)
                                    .height(7.dp)
                                    .clip(RoundedCornerShape(4.dp))
                                    .background(GuardColors.Border)
                            ) {
                                Box(
                                    modifier = Modifier
                                        .fillMaxWidth((pct / 100f).coerceIn(0.04f, 1f))
                                        .height(7.dp)
                                        .clip(RoundedCornerShape(4.dp))
                                        .background(barColor)
                                )
                            }
                            Text(
                                text = if (report.nearbyAps.isEmpty()) "No scan" else "$count AP · $pct%",
                                color = GuardColors.TextMuted,
                                fontSize = 10.sp,
                                modifier = Modifier.width(74.dp).padding(start = 8.dp)
                            )
                        }
                    }

                    Spacer(Modifier.height(8.dp))
                    if (report.nearbyAps.isNotEmpty()) {
                        SegmentedTabs(
                            tabs = listOf("2.4 GHz Graph", "5 GHz Graph"),
                            selectedIndex = bandTab,
                            onSelect = { bandTab = it }
                        )
                        Spacer(Modifier.height(8.dp))
                        WifiChannelSpectrumChart(aps = report.nearbyAps, is5Ghz = bandTab == 1)
                    } else {
                        Text(
                            text = if (!report.locationPermissionGranted) {
                                "Grant Location above and tap Re-Audit to measure live congestion from nearby routers."
                            } else {
                                "No nearby routers returned yet (ColorOS limits scans to 4 per 2 min). Wait briefly and tap Re-Audit."
                            },
                            color = GuardColors.TextMuted,
                            fontSize = 11.sp
                        )
                    }
                }
            }

            // Wi-Fi Security Summary Card
            item {
                GlassCard(
                    borderColor = if (report.evilTwinDetected || report.dnsHijackSuspected) GuardColors.Critical.copy(alpha = 0.6f) else GuardColors.BorderBright
                ) {
                    Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                        ScoreArcGauge(score = report.safetyScore, label = "Wi-Fi", size = 104.dp, strokeWidth = 9.dp)
                        Spacer(Modifier.width(14.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = if (report.connected) report.ssid else "No Wi-Fi Connected",
                                color = GuardColors.TextPrimary,
                                fontSize = 16.sp,
                                fontWeight = FontWeight.Bold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Spacer(Modifier.height(4.dp))
                            if (report.connected) {
                                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    RiskBadge(report.securityType, report.securityLevel)
                                    if (report.evilTwinDetected) RiskBadge("EVIL TWIN", RiskLevel.CRITICAL)
                                    if (report.dnsHijackSuspected) RiskBadge("DNS ALERT", RiskLevel.CRITICAL)
                                }
                                Spacer(Modifier.height(6.dp))
                                Text(
                                    text = "${report.wifiStandard} · ${report.band}" + if (currentCh > 0) " (Ch $currentCh)" else "",
                                    color = GuardColors.TextSecondary,
                                    fontSize = 12.sp
                                )
                                Text("Signal: ${report.rssi} dBm · Speed: ${report.linkSpeedMbps} Mbps", color = GuardColors.TextMuted, fontSize = 11.sp)
                            }
                        }
                    }

                    if (report.connected) {
                        Spacer(Modifier.height(10.dp))
                        HorizontalDivider(color = GuardColors.Border)
                        Spacer(Modifier.height(8.dp))
                        KeyValueRow("BSSID", report.bssid)
                        KeyValueRow("IP Address", "${report.ipAddress}/${report.prefixLength}")
                        KeyValueRow("Gateway", report.gatewayIp)
                        KeyValueRow("DNS Servers", report.dnsServers.joinToString(", ").ifEmpty { "None" })
                        KeyValueRow(
                            "ColorOS Private DNS",
                            report.privateDnsMode.replaceFirstChar { it.uppercase() },
                            valueColor = when (report.privateDnsMode) {
                                "hostname" -> GuardColors.Safe
                                "off" -> GuardColors.Warning
                                else -> GuardColors.Info
                            }
                        )
                        KeyValueRow("HTTP Proxy", report.httpProxy ?: "None", if (report.httpProxy != null) GuardColors.Warning else GuardColors.Safe)
                        if (report.gatewayLatencyMs != null) {
                            KeyValueRow(
                                "Gateway RTT / Jitter",
                                "${"%.1f".format(report.gatewayLatencyMs)} ms / ${"%.1f".format(report.gatewayJitterMs ?: 0.0)} ms",
                                if ((report.gatewayJitterMs ?: 0.0) > 40.0) GuardColors.Warning else GuardColors.Safe
                            )
                        }
                    }
                }
            }

            item { SectionHeader(title = "Audit Findings (${report.findings.size})") }
            items(report.findings) { finding -> FindingRow(finding) }

            if (report.nearbyAps.isNotEmpty()) {
                item { SectionHeader(title = "Nearby Access Points (${report.nearbyAps.size})", subtitle = "Channel, signal strength & security") }
                items(report.nearbyAps) { ap -> NearbyApRow(ap) }
            }
        }

        if (wifiHistory.isNotEmpty()) {
            item { SectionHeader(title = "Saved Wi-Fi Audit History", subtitle = "Last ${wifiHistory.size} checks") }
            items(wifiHistory, key = { it.id }) { h ->
                GlassCard(borderColor = if (h.flagged) GuardColors.Warning.copy(alpha = 0.5f) else GuardColors.Border) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(h.target, color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                            Text("${NetUtils.formatDateTime(h.timestampMs)} · ${h.summary}", color = GuardColors.TextMuted, fontSize = 11.sp)
                        }
                        RiskBadge("${h.scoreOrCount}/100", if (h.scoreOrCount >= 80) RiskLevel.SAFE else if (h.scoreOrCount >= 55) RiskLevel.WARNING else RiskLevel.CRITICAL)
                    }
                }
            }
        }

        item { Spacer(Modifier.height(12.dp)) }
    }
}

@Composable
private fun NearbyApRow(ap: NearbyAp) {
    GlassCard(
        borderColor = when {
            ap.suspectedEvilTwin -> GuardColors.Critical
            ap.isCurrent -> GuardColors.Safe.copy(alpha = 0.55f)
            else -> GuardColors.Border
        }
    ) {
        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Icon(
                imageVector = if (ap.suspectedEvilTwin) Icons.Rounded.Warning else Icons.Rounded.Wifi,
                contentDescription = null,
                tint = if (ap.suspectedEvilTwin) GuardColors.Critical else riskColor(ap.level),
                modifier = Modifier.size(20.dp)
            )
            Spacer(Modifier.width(10.dp))
            Column(modifier = Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = ap.ssid,
                        color = GuardColors.TextPrimary,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false)
                    )
                    if (ap.isCurrent) {
                        Spacer(Modifier.width(6.dp))
                        RiskBadge("CURRENT", RiskLevel.SAFE)
                    }
                }
                val band = if (ap.frequencyMhz >= 5925) "6G" else if (ap.frequencyMhz >= 4900) "5G" else "2.4G"
                val chTxt = if (ap.channel > 0) "Ch ${ap.channel}" else "${ap.frequencyMhz}MHz"
                Text("${ap.bssid} · $band $chTxt · ${ap.rssi} dBm", color = GuardColors.TextMuted, fontSize = 11.sp)
                if (ap.suspectedEvilTwin) {
                    Text("⚠ ${ap.twinReason}", color = GuardColors.Critical, fontSize = 11.sp, fontWeight = FontWeight.Medium)
                }
            }
            Spacer(Modifier.width(8.dp))
            RiskBadge(ap.securityLabel, ap.level)
        }
    }
}
