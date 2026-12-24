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
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.oneguard.netsec.data.NearbyAp
import com.oneguard.netsec.data.RiskLevel
import com.oneguard.netsec.data.WifiAuditReport
import com.oneguard.netsec.ui.components.FindingRow
import com.oneguard.netsec.ui.components.GlassCard
import com.oneguard.netsec.ui.components.KeyValueRow
import com.oneguard.netsec.ui.components.RiskBadge
import com.oneguard.netsec.ui.components.ScoreArcGauge
import com.oneguard.netsec.ui.components.SectionHeader
import com.oneguard.netsec.ui.components.riskColor
import com.oneguard.netsec.ui.theme.GuardColors

@Composable
fun WifiAuditScreen(
    report: WifiAuditReport?,
    scanning: Boolean,
    onRunAudit: () -> Unit,
    onRequestLocation: () -> Unit
) {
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
                    Text(
                        text = "Wi-Fi Auditor",
                        color = GuardColors.TextPrimary,
                        fontSize = 22.sp,
                        fontWeight = FontWeight.ExtraBold
                    )
                    Text(
                        text = "Encryption, Evil Twin, DNS hijack & proxy audit",
                        color = GuardColors.TextSecondary,
                        fontSize = 12.sp
                    )
                }
                Button(
                    onClick = onRunAudit,
                    enabled = !scanning,
                    shape = RoundedCornerShape(12.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = GuardColors.Info,
                        contentColor = GuardColors.Background
                    ),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 8.dp)
                ) {
                    if (scanning) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(16.dp),
                            color = GuardColors.Background,
                            strokeWidth = 2.dp
                        )
                    } else {
                        Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                    }
                    Spacer(Modifier.width(6.dp))
                    Text(if (scanning) "Auditing" else "Re-Audit", fontWeight = FontWeight.Bold, fontSize = 12.sp)
                }
            }
        }

        // Location permission banner for SSID/BSSID & Rogue AP scan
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
                            Text(
                                text = "Unlock SSID, BSSID & Evil Twin Scan",
                                color = GuardColors.TextPrimary,
                                fontSize = 13.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                text = "Android requires Location permission to read Wi-Fi names and detect nearby rogue access points.",
                                color = GuardColors.TextSecondary,
                                fontSize = 11.sp
                            )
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

        // Main Summary Card
        if (report != null) {
            item {
                GlassCard(
                    borderColor = if (report.evilTwinDetected || report.dnsHijackSuspected) {
                        GuardColors.Critical.copy(alpha = 0.6f)
                    } else GuardColors.BorderBright
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        ScoreArcGauge(
                            score = report.safetyScore,
                            label = "Wi-Fi",
                            size = 112.dp,
                            strokeWidth = 9.dp
                        )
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
                                Spacer(Modifier.height(8.dp))
                                Text(
                                    text = "${report.wifiStandard} · ${report.band}",
                                    color = GuardColors.TextSecondary,
                                    fontSize = 12.sp
                                )
                                Text(
                                    text = "Signal: ${report.rssi} dBm · Speed: ${report.linkSpeedMbps} Mbps",
                                    color = GuardColors.TextMuted,
                                    fontSize = 11.sp
                                )
                            } else {
                                Text(
                                    text = "Join a Wi-Fi network to run full security checks.",
                                    color = GuardColors.TextSecondary,
                                    fontSize = 12.sp
                                )
                            }
                        }
                    }

                    if (report.connected) {
                        Spacer(Modifier.height(12.dp))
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
                        KeyValueRow(
                            "HTTP Proxy",
                            report.httpProxy ?: "None",
                            valueColor = if (report.httpProxy != null) GuardColors.Warning else GuardColors.Safe
                        )
                        if (report.gatewayLatencyMs != null) {
                            KeyValueRow(
                                "Gateway RTT / Jitter",
                                "${"%.1f".format(report.gatewayLatencyMs)} ms / ${"%.1f".format(report.gatewayJitterMs ?: 0.0)} ms",
                                valueColor = if ((report.gatewayJitterMs ?: 0.0) > 40.0) GuardColors.Warning else GuardColors.Safe
                            )
                        }
                    }
                }
            }

            // Findings
            item {
                SectionHeader(
                    title = "Audit Findings (${report.findings.size})",
                    subtitle = "Non-root checks; Android 10+ restricts direct ARP table reads"
                )
            }
            items(report.findings) { finding ->
                FindingRow(finding)
            }

            // Nearby Access Points
            if (report.nearbyAps.isNotEmpty()) {
                item {
                    SectionHeader(
                        title = "Nearby Access Points (${report.nearbyAps.size})",
                        subtitle = "Sorted by signal strength · Rogue AP mismatches flagged"
                    )
                }
                items(report.nearbyAps) { ap ->
                    NearbyApRow(ap)
                }
            }
        } else {
            item {
                GlassCard {
                    Text("Running initial Wi-Fi security audit...", color = GuardColors.TextSecondary, fontSize = 13.sp)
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
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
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
                        RiskBadge("CONNECTED", RiskLevel.SAFE)
                    }
                }
                val band = if (ap.frequencyMhz >= 5925) "6 GHz" else if (ap.frequencyMhz >= 4900) "5 GHz" else "2.4 GHz"
                Text(
                    text = "${ap.bssid} · $band · ${ap.rssi} dBm",
                    color = GuardColors.TextMuted,
                    fontSize = 11.sp
                )
                if (ap.suspectedEvilTwin) {
                    Text(
                        text = "⚠ ${ap.twinReason}",
                        color = GuardColors.Critical,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Medium
                    )
                }
            }
            Spacer(Modifier.width(8.dp))
            RiskBadge(ap.securityLabel, ap.level)
        }
    }
}
