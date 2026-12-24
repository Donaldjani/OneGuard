package com.oneguard.netsec.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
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
                    Text("Encryption, channel spectrum, Evil Twin & DNS", color = GuardColors.TextSecondary, fontSize = 12.sp)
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
                            Text("Unlock Channel Inspector & Evil Twin Scan", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                            Text("Android requires Location permission to read Wi-Fi SSID, BSSID, and nearby AP channels.", color = GuardColors.TextSecondary, fontSize = 11.sp)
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

        if (report != null) {
            item {
                GlassCard(
                    borderColor = if (report.evilTwinDetected || report.dnsHijackSuspected) GuardColors.Critical.copy(alpha = 0.6f) else GuardColors.BorderBright
                ) {
                    Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                        ScoreArcGauge(score = report.safetyScore, label = "Wi-Fi", size = 108.dp, strokeWidth = 9.dp)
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
                                val curCh = WifiAuditor.frequencyToChannel(report.frequencyMhz)
                                Text(
                                    text = "${report.wifiStandard} · ${report.band}" + if (curCh > 0) " (Ch $curCh)" else "",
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

            // Wi-Fi Channel Spectrum Inspector
            if (report.nearbyAps.isNotEmpty()) {
                val best24 = WifiAuditor.recommendBest24GhzChannel(report.nearbyAps)
                val best5 = WifiAuditor.recommendBest5GhzChannel(report.nearbyAps)
                item {
                    GlassCard {
                        SectionHeader(
                            title = "Wi-Fi Channel Inspector",
                            subtitle = "Green = your AP · Red = Rogue AP · Orange = strong overlap"
                        )
                        Spacer(Modifier.height(8.dp))
                        SegmentedTabs(
                            tabs = listOf("2.4 GHz (Best: Ch $best24)", "5 GHz (Best: Ch $best5)"),
                            selectedIndex = bandTab,
                            onSelect = { bandTab = it }
                        )
                        Spacer(Modifier.height(10.dp))
                        WifiChannelSpectrumChart(
                            aps = report.nearbyAps,
                            is5Ghz = bandTab == 1
                        )
                        Spacer(Modifier.height(6.dp))
                        Text(
                            text = if (bandTab == 0) {
                                "Tip: On 2.4 GHz, only channels 1, 6, and 11 don't overlap. Least crowded here: Ch $best24."
                            } else {
                                "Tip: 5 GHz offers wider bandwidth & lower interference. Least crowded here: Ch $best5."
                            },
                            color = GuardColors.TextMuted,
                            fontSize = 11.sp
                        )
                    }
                }
            }

            item { SectionHeader(title = "Audit Findings (${report.findings.size})") }
            items(report.findings) { finding -> FindingRow(finding) }

            if (report.nearbyAps.isNotEmpty()) {
                item {
                    SectionHeader(
                        title = "Nearby Access Points (${report.nearbyAps.size})",
                        subtitle = "Channel, signal strength & security"
                    )
                }
                items(report.nearbyAps) { ap -> NearbyApRow(ap) }
            }
        }

        if (wifiHistory.isNotEmpty()) {
            item { SectionHeader(title = "Saved Wi-Fi Audit History", subtitle = "Last ${wifiHistory.size} checks") }
            items(wifiHistory, key = { it.id }) { h ->
                GlassCard(borderColor = if (h.flagged) GuardColors.Warning.copy(alpha = 0.5f) else GuardColors.Border) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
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
