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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AirplanemodeActive
import androidx.compose.material.icons.rounded.BatteryChargingFull
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.CellTower
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.DarkMode
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.LightMode
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.NotificationsActive
import androidx.compose.material.icons.rounded.NotificationsOff
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Router
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material.icons.rounded.WifiCalling
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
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
import com.oneguard.netsec.data.ThemeMode
import com.oneguard.netsec.data.TrafficStats
import com.oneguard.netsec.data.VpnMode
import com.oneguard.netsec.data.VpnRuntimeStatus
import com.oneguard.netsec.data.WifiAuditReport
import com.oneguard.netsec.security.CellularSignalSnapshot
import com.oneguard.netsec.ui.GuardConfigUiState
import com.oneguard.netsec.ui.components.BlockedRatioBar
import com.oneguard.netsec.ui.components.FindingRow
import com.oneguard.netsec.ui.components.GlassCard
import com.oneguard.netsec.ui.components.KeyValueRow
import com.oneguard.netsec.ui.components.MetricTile
import com.oneguard.netsec.ui.components.RiskBadge
import com.oneguard.netsec.ui.components.ScoreArcGauge
import com.oneguard.netsec.ui.components.SectionHeader
import com.oneguard.netsec.ui.components.TopBlockedBarChart
import com.oneguard.netsec.ui.components.riskColor
import com.oneguard.netsec.ui.theme.GuardColors
import com.oneguard.netsec.util.NetUtils

@Composable
fun DashboardScreen(
    securityScore: Int,
    vpnStatus: VpnRuntimeStatus,
    config: GuardConfigUiState,
    stats: TrafficStats,
    wifiReport: WifiAuditReport?,
    cellular: CellularSignalSnapshot,
    lanDevices: List<LanDevice>,
    lastCrash: Pair<Long, String>? = null,
    onShareCrash: (String) -> Unit = {},
    onDismissCrash: () -> Unit = {},
    onShareDiagnostics: () -> Unit = {},
    onOpenVpnSettings: () -> Unit = {},
    onToggleVpn: () -> Unit,
    onSelectMode: (VpnMode) -> Unit,
    onToggleTheme: () -> Unit,
    onToggleAlerts: (Boolean) -> Unit,
    onSelectSim: (Int) -> Unit,
    onRefreshCellular: () -> Unit,
    onOpenMobileNetworkSettings: () -> Unit,
    onOpenOperatorSettings: () -> Unit,
    onOpenAirplaneSettings: () -> Unit,
    onOpenWifiCallingSettings: () -> Unit,
    onRequestBatteryOptimization: () -> Unit,
    onOpenAppSettings: () -> Unit,
    onOpenSuite: () -> Unit,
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
        // Header with Pro Suite, Theme & Alert Toggles
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "OneGuard v1.9",
                        color = GuardColors.TextPrimary,
                        fontSize = 22.sp,
                        fontWeight = FontWeight.ExtraBold
                    )
                    Text(
                        text = "OnePlus 11 · ColorOS Defense Suite",
                        color = GuardColors.TextSecondary,
                        fontSize = 11.sp
                    )
                }
                OutlinedButton(
                    onClick = onOpenSuite,
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.dp, GuardColors.Safe),
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                ) {
                    Text("Pro Suite", color = GuardColors.Safe, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                }
                IconButton(onClick = { onToggleAlerts(!config.alertsEnabled) }) {
                    Icon(
                        imageVector = if (config.alertsEnabled) Icons.Rounded.NotificationsActive else Icons.Rounded.NotificationsOff,
                        contentDescription = "Toggle security alerts",
                        tint = if (config.alertsEnabled) GuardColors.Safe else GuardColors.TextMuted
                    )
                }
                IconButton(onClick = onToggleTheme) {
                    Icon(
                        imageVector = if (config.themeMode == ThemeMode.DARK) Icons.Rounded.LightMode else Icons.Rounded.DarkMode,
                        contentDescription = "Toggle theme",
                        tint = GuardColors.Info
                    )
                }
            }
        }

        // Local-Only Last Crash Report Card (zero telemetry)
        if (lastCrash != null) {
            item {
                val (crashTs, crashText) = lastCrash
                val preview = crashText.lineSequence().take(3).joinToString("\n")
                GlassCard(
                    borderColor = GuardColors.Critical.copy(alpha = 0.7f),
                    containerColor = GuardColors.CriticalBg.copy(alpha = 0.45f)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                            Icon(Icons.Rounded.Warning, contentDescription = null, tint = GuardColors.Critical, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(8.dp))
                            Column {
                                Text("Last Crash Report (Local Only)", color = GuardColors.Critical, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                                Text(NetUtils.formatDateTime(crashTs), color = GuardColors.TextMuted, fontSize = 10.sp)
                            }
                        }
                    }
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = preview,
                        color = GuardColors.TextSecondary,
                        fontSize = 10.sp,
                        lineHeight = 14.sp,
                        maxLines = 4,
                        overflow = TextOverflow.Ellipsis
                    )
                    Spacer(Modifier.height(8.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = { onShareCrash(crashText) },
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(9.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Critical, contentColor = GuardColors.TextPrimary),
                            contentPadding = PaddingValues(vertical = 6.dp)
                        ) {
                            Icon(Icons.Rounded.Share, contentDescription = null, modifier = Modifier.size(14.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Share Log", fontSize = 11.sp, fontWeight = FontWeight.Bold)
                        }
                        OutlinedButton(
                            onClick = onDismissCrash,
                            shape = RoundedCornerShape(9.dp),
                            border = BorderStroke(1.dp, GuardColors.BorderBright),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp)
                        ) {
                            Icon(Icons.Rounded.DeleteOutline, contentDescription = null, tint = GuardColors.TextSecondary, modifier = Modifier.size(14.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Dismiss", color = GuardColors.TextPrimary, fontSize = 11.sp)
                        }
                    }
                }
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
                                    VpnMode.DNS_SHIELD -> {
                                        val resLabel = if (config.selectedResolvers.size > 1) {
                                            "${config.selectedResolvers.size} DNS ${if (config.hedgedDohEnabled) "Racing" else "Failover"}"
                                        } else {
                                            vpnStatus.activeResolver.displayName
                                        }
                                        val bypassNote = if (config.bypassedPackages.isNotEmpty()) " · ${config.bypassedPackages.size} bypassed" else ""
                                        "$resLabel (${if (config.dohEnabled) "DoH" else "UDP"})" +
                                            (if (config.aggressiveAdBlock) " · Aggressive" else " · IPv4+IPv6") + bypassNote
                                    }
                                    VpnMode.APP_FIREWALL ->
                                        "Blocking ${vpnStatus.blockedAppsCount} app(s) with TLS SNI log."
                                }
                            } else {
                                "Tap Enable Shield for autonomous DoH ad/tracker blocking or per-app firewall."
                            },
                            color = GuardColors.TextSecondary,
                            fontSize = 12.sp,
                            lineHeight = 16.sp
                        )
                        if (!vpnStatus.lastError.isNullOrBlank()) {
                            Spacer(Modifier.height(4.dp))
                            Text(
                                text = vpnStatus.lastError,
                                color = if (vpnStatus.lastError.startsWith("Starting")) GuardColors.Info else GuardColors.Critical,
                                fontSize = 11.sp,
                                lineHeight = 14.sp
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
                        if (!vpnStatus.running) {
                            Spacer(Modifier.height(6.dp))
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                OutlinedButton(
                                    onClick = onShareDiagnostics,
                                    modifier = Modifier.weight(1f),
                                    shape = RoundedCornerShape(8.dp),
                                    border = BorderStroke(1.dp, GuardColors.BorderBright),
                                    contentPadding = PaddingValues(horizontal = 6.dp, vertical = 2.dp)
                                ) {
                                    Icon(Icons.Rounded.Share, contentDescription = null, tint = GuardColors.Info, modifier = Modifier.size(12.dp))
                                    Spacer(Modifier.width(3.dp))
                                    Text("Shield Log", color = GuardColors.Info, fontSize = 10.sp, maxLines = 1)
                                }
                                OutlinedButton(
                                    onClick = onOpenVpnSettings,
                                    modifier = Modifier.weight(1f),
                                    shape = RoundedCornerShape(8.dp),
                                    border = BorderStroke(1.dp, GuardColors.BorderBright),
                                    contentPadding = PaddingValues(horizontal = 6.dp, vertical = 2.dp)
                                ) {
                                    Icon(Icons.Rounded.Settings, contentDescription = null, tint = GuardColors.TextSecondary, modifier = Modifier.size(12.dp))
                                    Spacer(Modifier.width(3.dp))
                                    Text("VPN Settings", color = GuardColors.TextPrimary, fontSize = 10.sp, maxLines = 1)
                                }
                            }
                        }
                    }
                }
            }
        }

        // Mode Switcher
        item {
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
                            Text(mode.label, color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold, maxLines = 1)
                        }
                        Spacer(Modifier.height(4.dp))
                        Text(
                            text = if (mode == VpnMode.DNS_SHIELD) "IPv4+IPv6 DoH & AdBlock" else "${config.blockedPackages.size} apps blackholed",
                            color = GuardColors.TextSecondary,
                            fontSize = 11.sp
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
                    sublabel = "Lifetime: ${stats.cumulativeQueries}",
                    icon = Icons.Rounded.Dns,
                    accent = GuardColors.Info,
                    modifier = Modifier.weight(1f),
                    onClick = { onNavigateTab(3) }
                )
                MetricTile(
                    label = "Blocked",
                    value = "${stats.blockedCount}",
                    sublabel = "Lifetime: ${stats.cumulativeBlocked}",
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
                    label = "Filter Lists",
                    value = "${config.builtinDomainCount + config.communityDomainCount}",
                    sublabel = if (config.aggressiveAdBlock) "Aggressive mode" else "Balanced mode",
                    icon = Icons.Rounded.Lock,
                    accent = GuardColors.Safe,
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

        // Traffic Chart & Top Blocked Domains
        item {
            GlassCard {
                SectionHeader(title = "Ad & Threat Blocking Analytics")
                Spacer(Modifier.height(6.dp))
                BlockedRatioBar(allowed = stats.allowedCount, blocked = stats.blockedCount)
                if (stats.topBlockedDomains.isNotEmpty()) {
                    Spacer(Modifier.height(12.dp))
                    Text("Top Blocked Targets", color = GuardColors.TextSecondary, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                    Spacer(Modifier.height(6.dp))
                    TopBlockedBarChart(stats.topBlockedDomains)
                }
            }
        }

        // Cellular Signal Monitor & Optimizer
        item {
            GlassCard(
                borderColor = riskColor(cellular.qualityLevel).copy(alpha = 0.45f)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                        Box(
                            modifier = Modifier
                                .size(38.dp)
                                .clip(CircleShape)
                                .background(riskColor(cellular.qualityLevel).copy(alpha = 0.14f)),
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(Icons.Rounded.CellTower, contentDescription = null, tint = riskColor(cellular.qualityLevel))
                        }
                        Spacer(Modifier.width(10.dp))
                        Column {
                            Text("Cellular Signal Optimizer", color = GuardColors.TextPrimary, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                            Text("${cellular.carrierName} · ${cellular.networkTypeLabel}", color = GuardColors.TextSecondary, fontSize = 11.sp)
                        }
                    }
                    IconButton(onClick = onRefreshCellular, modifier = Modifier.size(32.dp)) {
                        Icon(Icons.Rounded.Refresh, contentDescription = "Refresh cell signal", tint = GuardColors.Info, modifier = Modifier.size(18.dp))
                    }
                }
                Spacer(Modifier.height(8.dp))
                // Dual-SIM selector chips
                if (cellular.availableSims.size > 1) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        cellular.availableSims.forEach { sim ->
                            val selected = sim.subscriptionId == cellular.selectedSubscriptionId
                            OutlinedButton(
                                onClick = { onSelectSim(sim.subscriptionId) },
                                shape = RoundedCornerShape(8.dp),
                                border = BorderStroke(1.dp, if (selected) GuardColors.Safe else GuardColors.Border),
                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                            ) {
                                Text(
                                    text = "${sim.displayName}: ${sim.carrierName.ifBlank { "Carrier" }.take(12)}",
                                    color = if (selected) GuardColors.Safe else GuardColors.TextSecondary,
                                    fontSize = 11.sp,
                                    fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium
                                )
                            }
                        }
                    }
                    Spacer(Modifier.height(8.dp))
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = cellular.signalDbm?.let { "$it dBm" } ?: "Reading…",
                        color = riskColor(cellular.qualityLevel),
                        fontSize = 20.sp,
                        fontWeight = FontWeight.ExtraBold
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(3.dp), verticalAlignment = Alignment.Bottom) {
                        for (b in 1..4) {
                            val active = b <= cellular.levelBars
                            Box(
                                modifier = Modifier
                                    .width(7.dp)
                                    .height((6 + b * 5).dp)
                                    .clip(RoundedCornerShape(2.dp))
                                    .background(if (active) riskColor(cellular.qualityLevel) else GuardColors.Border)
                            )
                        }
                    }
                    RiskBadge(cellular.qualityLabel, cellular.qualityLevel)
                }
                Spacer(Modifier.height(6.dp))
                KeyValueRow("Channel / Tower", cellular.bandOrChannel)
                KeyValueRow("Quality (RSRQ/SINR)", cellular.rsrqOrSinr)
                if (cellular.visibleTowers.isNotEmpty()) {
                    Spacer(Modifier.height(6.dp))
                    Text("Visible Cell Towers (${cellular.visibleTowers.size})", color = GuardColors.TextSecondary, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                    cellular.visibleTowers.take(4).forEach { tower ->
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(vertical = 2.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "${tower.tech} · ${tower.channelLabel}" + if (tower.registered) " (SERVING)" else "",
                                color = if (tower.registered) GuardColors.Safe else GuardColors.TextSecondary,
                                fontSize = 10.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f)
                            )
                            Text(
                                text = "${tower.dbm} dBm",
                                color = riskColor(tower.qualityLevel),
                                fontSize = 10.sp,
                                fontWeight = FontWeight.Bold
                            )
                        }
                    }
                }
                Spacer(Modifier.height(4.dp))
                Text(cellular.note, color = GuardColors.TextMuted, fontSize = 10.sp, lineHeight = 14.sp)
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    OutlinedButton(
                        onClick = onOpenMobileNetworkSettings,
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(9.dp),
                        border = BorderStroke(1.dp, GuardColors.Info),
                        contentPadding = PaddingValues(horizontal = 6.dp, vertical = 6.dp)
                    ) {
                        Text("5G / 4G Mode", color = GuardColors.Info, fontSize = 11.sp, fontWeight = FontWeight.Bold, maxLines = 1)
                    }
                    OutlinedButton(
                        onClick = onOpenOperatorSettings,
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(9.dp),
                        border = BorderStroke(1.dp, GuardColors.BorderBright),
                        contentPadding = PaddingValues(horizontal = 6.dp, vertical = 6.dp)
                    ) {
                        Text("Pick Carrier", color = GuardColors.TextPrimary, fontSize = 11.sp, maxLines = 1)
                    }
                }
                Spacer(Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    OutlinedButton(
                        onClick = onOpenAirplaneSettings,
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(9.dp),
                        border = BorderStroke(1.dp, GuardColors.BorderBright),
                        contentPadding = PaddingValues(horizontal = 6.dp, vertical = 6.dp)
                    ) {
                        Icon(Icons.Rounded.AirplanemodeActive, contentDescription = null, tint = GuardColors.Info, modifier = Modifier.size(14.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Reset Modem", color = GuardColors.TextPrimary, fontSize = 11.sp, maxLines = 1)
                    }
                    OutlinedButton(
                        onClick = onOpenWifiCallingSettings,
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(9.dp),
                        border = BorderStroke(1.dp, GuardColors.BorderBright),
                        contentPadding = PaddingValues(horizontal = 6.dp, vertical = 6.dp)
                    ) {
                        Icon(Icons.Rounded.WifiCalling, contentDescription = null, tint = GuardColors.Safe, modifier = Modifier.size(14.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Wi-Fi Calling", color = GuardColors.TextPrimary, fontSize = 11.sp, maxLines = 1)
                    }
                }
                Spacer(Modifier.height(4.dp))
                Text("Power-user tip: Dial *#*#4636#*#* in Phone app → Phone info to lock NR-only or LTE-only.", color = GuardColors.TextMuted, fontSize = 9.sp)
            }
        }

        // Wi-Fi Quick Snapshot
        item {
            GlassCard(onClick = { onNavigateTab(1) }) {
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
                        Icon(Icons.Rounded.Wifi, contentDescription = null, tint = GuardColors.Info, modifier = Modifier.size(22.dp))
                    }
                    Spacer(Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = if (wifiReport?.connected == true) wifiReport.ssid else "Wi-Fi Auditor & Channels",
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
                                "Audit encryption, Evil Twin, DNS & channel spectrum"
                            },
                            color = GuardColors.TextSecondary,
                            fontSize = 12.sp
                        )
                    }
                    Icon(Icons.Rounded.ChevronRight, contentDescription = null, tint = GuardColors.TextMuted)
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
                            text = if (config.batteryUnrestricted) "ColorOS Keep-Alive Ready" else "Keep OneGuard Alive on ColorOS",
                            color = GuardColors.TextPrimary,
                            fontSize = 14.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            text = if (config.batteryUnrestricted) {
                                "Battery optimization disabled. Tip: Add the OneGuard Quick Settings tile in your ColorOS shade!"
                            } else {
                                "Disable battery optimization & lock OneGuard in Recents so ColorOS doesn't stop your VPN."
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
                            colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Warning, contentColor = GuardColors.Background),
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
                            Icon(Icons.Rounded.Settings, contentDescription = null, tint = GuardColors.TextSecondary, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("App Info", color = GuardColors.TextPrimary, fontSize = 12.sp)
                        }
                    }
                }
            }
        }

        val urgentFindings = wifiReport?.findings
            ?.filter { it.level == RiskLevel.CRITICAL || it.level == RiskLevel.WARNING }
            ?.take(2)
            .orEmpty()
        if (urgentFindings.isNotEmpty()) {
            item { SectionHeader(title = "Attention Needed", subtitle = "From latest Wi-Fi audit") }
            urgentFindings.forEach { finding -> item { FindingRow(finding) } }
        }

        item { Spacer(Modifier.height(12.dp)) }
    }
}
