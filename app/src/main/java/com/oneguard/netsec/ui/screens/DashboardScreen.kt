package com.oneguard.netsec.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.BatteryChargingFull
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Router
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.oneguard.netsec.data.LanDevice
import com.oneguard.netsec.data.RiskLevel
import com.oneguard.netsec.data.TrafficStats
import com.oneguard.netsec.data.VpnMode
import com.oneguard.netsec.data.VpnRuntimeStatus
import com.oneguard.netsec.data.WifiAuditReport
import com.oneguard.netsec.ui.GuardConfigUiState
import com.oneguard.netsec.ui.components.FindingRow
import com.oneguard.netsec.ui.components.GlassCard
import com.oneguard.netsec.ui.components.MetricTile
import com.oneguard.netsec.ui.components.RiskBadge
import com.oneguard.netsec.ui.components.ScoreArcGauge
import com.oneguard.netsec.ui.components.SectionHeader
import com.oneguard.netsec.ui.theme.GuardColors

@Composable
fun DashboardScreen(
    securityScore: Int,
    vpnStatus: VpnRuntimeStatus,
    config: GuardConfigUiState,
    stats: TrafficStats,
    wifiReport: WifiAuditReport?,
    lanDevices: List<LanDevice>,
    onToggleVpn: () -> Unit,
    onSelectMode: (VpnMode) -> Unit,
    onRequestBatteryOptimization: () -> Unit,
    onOpenAppSettings: () -> Unit,
    onNavigateTab: (Int) -> Unit
) {
    val unknownCount = lanDevices.count { it.isNewUnknown && !it.isTrusted }
    val statusLabel = when {
        securityScore >= 80 -> "Strong"
        securityScore >= 55 -> "Fair"
        else -> "At Risk"
    }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .background(GuardColors.Background),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Header
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column {
                    Text(
                        text = "OneGuard",
                        color = GuardColors.TextPrimary,
                        fontSize = 24.sp,
                        fontWeight = FontWeight.ExtraBold
                    )
                    Text(
                        text = "OnePlus 11 · ColorOS Network Defense",
                        color = GuardColors.TextSecondary,
                        fontSize = 12.sp
                    )
                }
                RiskBadge(
                    label = if (vpnStatus.running) "SHIELD ON" else "STANDBY",
                    level = if (vpnStatus.running) RiskLevel.SAFE else RiskLevel.WARNING
                )
            }
        }

        // Hero Shield Card
        item {
            GlassCard(
                borderColor = if (vpnStatus.running) GuardColors.Safe.copy(alpha = 0.55f) else GuardColors.BorderBright,
                containerColor = if (vpnStatus.running) GuardColors.SafeBg.copy(alpha = 0.35f) else GuardColors.Surface
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    ScoreArcGauge(score = securityScore, label = statusLabel)
                    Spacer(Modifier.width(14.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = if (vpnStatus.running) "Protection Active" else "Shield Paused",
                            color = GuardColors.TextPrimary,
                            fontSize = 17.sp,
                            fontWeight = FontWeight.Bold
                        )
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = if (vpnStatus.running) {
                                when (vpnStatus.mode) {
                                    VpnMode.DNS_SHIELD ->
                                        "${vpnStatus.activeResolver.displayName} (${if (config.dohEnabled) "DoH" else "UDP"}) filtering all apps."
                                    VpnMode.APP_FIREWALL ->
                                        "Blocking internet for ${vpnStatus.blockedAppsCount} app(s) with TLS SNI logging."
                                }
                            } else {
                                "Start local on-device VPN to filter trackers, encrypt DNS, or block apps — no root needed."
                            },
                            color = GuardColors.TextSecondary,
                            fontSize = 12.sp,
                            lineHeight = 16.sp
                        )
                        if (!vpnStatus.lastError.isNullOrBlank()) {
                            Spacer(Modifier.height(4.dp))
                            Text(
                                text = vpnStatus.lastError,
                                color = GuardColors.Critical,
                                fontSize = 11.sp
                            )
                        }
                        Spacer(Modifier.height(10.dp))
                        Button(
                            onClick = onToggleVpn,
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(12.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = if (vpnStatus.running) GuardColors.SurfaceElevated else GuardColors.Safe,
                                contentColor = if (vpnStatus.running) GuardColors.TextPrimary else GuardColors.Background
                            ),
                            border = if (vpnStatus.running) BorderStroke(1.dp, GuardColors.Critical.copy(alpha = 0.5f)) else null
                        ) {
                            Icon(
                                imageVector = if (vpnStatus.running) Icons.Rounded.PowerSettingsNew else Icons.Rounded.Shield,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(Modifier.width(6.dp))
                            Text(
                                text = if (vpnStatus.running) "Stop Shield" else "Enable Shield",
                                fontWeight = FontWeight.Bold,
                                fontSize = 13.sp
                            )
                        }
                    }
                }
            }
        }

        // Protection Mode Switcher
        item {
            SectionHeader(
                title = "Local VPN Mode",
                subtitle = "Android allows one active tunnel mode at a time"
            )
            Spacer(Modifier.height(6.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                VpnMode.entries.forEach { mode ->
                    val selected = config.vpnMode == mode
                    GlassCard(
                        modifier = Modifier.weight(1f),
                        borderColor = if (selected) GuardColors.Safe else GuardColors.Border,
                        containerColor = if (selected) GuardColors.SafeBg.copy(alpha = 0.5f) else GuardColors.Surface,
                        onClick = { onSelectMode(mode) }
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                imageVector = if (mode == VpnMode.DNS_SHIELD) Icons.Rounded.Dns else Icons.Rounded.Block,
                                contentDescription = null,
                                tint = if (selected) GuardColors.Safe else GuardColors.TextSecondary,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(Modifier.width(6.dp))
                            Text(
                                text = mode.label,
                                color = GuardColors.TextPrimary,
                                fontSize = 13.sp,
                                fontWeight = FontWeight.Bold,
                                maxLines = 1
                            )
                        }
                        Spacer(Modifier.height(6.dp))
                        Text(
                            text = if (mode == VpnMode.DNS_SHIELD) {
                                "All apps · DoH & tracker blocker"
                            } else {
                                "${config.blockedPackages.size} apps · Zero-leak blackhole"
                            },
                            color = GuardColors.TextSecondary,
                            fontSize = 11.sp,
                            lineHeight = 14.sp
                        )
                    }
                }
            }
        }

        // Live Stats Grid
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                MetricTile(
                    label = "DNS Queries",
                    value = "${stats.totalQueries}",
                    sublabel = "Live session",
                    icon = Icons.Rounded.Dns,
                    accent = GuardColors.Info,
                    modifier = Modifier.weight(1f),
                    onClick = { onNavigateTab(3) }
                )
                MetricTile(
                    label = "Blocked",
                    value = "${stats.blockedCount}",
                    sublabel = if (stats.firewallBlockedPackets > 0) "${stats.firewallBlockedPackets} firewall drops" else "Ads / trackers",
                    icon = Icons.Rounded.Security,
                    accent = GuardColors.Critical,
                    modifier = Modifier.weight(1f),
                    onClick = { onNavigateTab(3) }
                )
            }
            Spacer(Modifier.height(10.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                MetricTile(
                    label = "Blocked Apps",
                    value = "${config.blockedPackages.size}",
                    sublabel = "Tap to manage",
                    icon = Icons.Rounded.Lock,
                    accent = GuardColors.Warning,
                    modifier = Modifier.weight(1f),
                    onClick = { onNavigateTab(3) }
                )
                MetricTile(
                    label = "LAN Devices",
                    value = if (lanDevices.isEmpty()) "—" else "${lanDevices.size}",
                    sublabel = if (unknownCount > 0) "$unknownCount unknown!" else "Tap to scan",
                    icon = Icons.Rounded.Router,
                    accent = if (unknownCount > 0) GuardColors.Warning else GuardColors.Safe,
                    modifier = Modifier.weight(1f),
                    onClick = { onNavigateTab(2) }
                )
            }
        }

        // Wi-Fi Quick Snapshot
        item {
            GlassCard(
                onClick = { onNavigateTab(1) }
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Box(
                        modifier = Modifier
                            .size(40.dp)
                            .clip(CircleShape)
                            .background(GuardColors.InfoBg),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Wifi,
                            contentDescription = null,
                            tint = GuardColors.Info,
                            modifier = Modifier.size(22.dp)
                        )
                    }
                    Spacer(Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = if (wifiReport?.connected == true) wifiReport.ssid else "Wi-Fi Security Audit",
                            color = GuardColors.TextPrimary,
                            fontSize = 14.sp,
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = if (wifiReport?.connected == true) {
                                "${wifiReport.securityType} · ${wifiReport.band} · Score ${wifiReport.safetyScore}/100"
                            } else {
                                "Tap to inspect Wi-Fi encryption, Evil Twin & DNS"
                            },
                            color = GuardColors.TextSecondary,
                            fontSize = 12.sp
                        )
                    }
                    Icon(
                        imageVector = Icons.Rounded.ChevronRight,
                        contentDescription = null,
                        tint = GuardColors.TextMuted
                    )
                }
            }
        }

        // ColorOS Keep-Alive Optimization Card
        item {
            GlassCard(
                borderColor = if (config.batteryUnrestricted) GuardColors.Safe.copy(alpha = 0.35f) else GuardColors.Warning.copy(alpha = 0.45f)
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = if (config.batteryUnrestricted) Icons.Rounded.CheckCircle else Icons.Rounded.BatteryChargingFull,
                        contentDescription = null,
                        tint = if (config.batteryUnrestricted) GuardColors.Safe else GuardColors.Warning,
                        modifier = Modifier.size(22.dp)
                    )
                    Spacer(Modifier.width(10.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = if (config.batteryUnrestricted) {
                                "ColorOS Background Protection Ready"
                            } else {
                                "Keep OneGuard Alive on ColorOS"
                            },
                            color = GuardColors.TextPrimary,
                            fontSize = 14.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            text = if (config.batteryUnrestricted) {
                                "Battery optimization is disabled so ColorOS won't kill your VPN shield."
                            } else {
                                "ColorOS aggressively suspends background VPNs. Allow background activity & lock OneGuard in Recents."
                            },
                            color = GuardColors.TextSecondary,
                            fontSize = 12.sp,
                            lineHeight = 16.sp
                        )
                    }
                }
                if (!config.batteryUnrestricted) {
                    Spacer(Modifier.height(10.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = onRequestBatteryOptimization,
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(10.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = GuardColors.Warning,
                                contentColor = GuardColors.Background
                            ),
                            contentPadding = PaddingValues(vertical = 8.dp)
                        ) {
                            Text("Allow Unrestricted", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                        }
                        OutlinedButton(
                            onClick = onOpenAppSettings,
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(1.dp, GuardColors.BorderBright),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Settings,
                                contentDescription = null,
                                tint = GuardColors.TextSecondary,
                                modifier = Modifier.size(16.dp)
                            )
                            Spacer(Modifier.width(4.dp))
                            Text("App Info", color = GuardColors.TextPrimary, fontSize = 12.sp)
                        }
                    }
                }
            }
        }

        // Top Security Findings Preview
        val urgentFindings = wifiReport?.findings
            ?.filter { it.level == RiskLevel.CRITICAL || it.level == RiskLevel.WARNING }
            ?.take(2)
            .orEmpty()
        if (urgentFindings.isNotEmpty()) {
            item {
                SectionHeader(title = "Attention Needed", subtitle = "Latest findings from your Wi-Fi audit")
            }
            urgentFindings.forEach { finding ->
                item { FindingRow(finding) }
            }
        }

        item { Spacer(Modifier.height(12.dp)) }
    }
}
