package com.oneguard.netsec.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Error
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.oneguard.netsec.data.ApkScanReport
import com.oneguard.netsec.data.AppDataUsageItem
import com.oneguard.netsec.data.AppThreatItem
import com.oneguard.netsec.data.BleTrackerItem
import com.oneguard.netsec.data.DevicePostureReport
import com.oneguard.netsec.data.FullSuiteScanSummary
import com.oneguard.netsec.data.IdsAnomaly
import com.oneguard.netsec.data.LinkHealthSnapshot
import com.oneguard.netsec.data.NetworkProfile
import com.oneguard.netsec.data.PhishingScanReport
import com.oneguard.netsec.data.PrivacyScorecard
import com.oneguard.netsec.data.RiskLevel
import com.oneguard.netsec.data.RouterCheckReport
import com.oneguard.netsec.data.ShieldSelfTestReport
import com.oneguard.netsec.security.WireGuardBlueprint
import com.oneguard.netsec.ui.GuardConfigUiState
import com.oneguard.netsec.ui.components.FindingRow
import com.oneguard.netsec.ui.components.GlassCard
import com.oneguard.netsec.ui.components.KeyValueRow
import com.oneguard.netsec.ui.components.RiskBadge
import com.oneguard.netsec.ui.components.SectionHeader
import com.oneguard.netsec.ui.components.riskColor
import com.oneguard.netsec.ui.theme.GuardColors
import com.oneguard.netsec.util.NetUtils

@Composable
fun SuiteScreen(
    config: GuardConfigUiState,
    linkHealth: LinkHealthSnapshot,
    privacyScorecard: PrivacyScorecard,
    idsAnomalies: List<IdsAnomaly>,
    selfTestReport: ShieldSelfTestReport?,
    selfTestLoading: Boolean,
    fullScanSummary: FullSuiteScanSummary? = null,
    fullScanning: Boolean = false,
    postureReport: DevicePostureReport? = null,
    postureScanning: Boolean = false,
    appThreats: List<AppThreatItem> = emptyList(),
    appThreatScanning: Boolean = false,
    apkScanReport: ApkScanReport? = null,
    apkScanning: Boolean = false,
    appUsage: List<AppDataUsageItem>,
    hasUsageAccess: Boolean,
    bleTrackers: List<BleTrackerItem>,
    bleScanning: Boolean,
    bleMessage: String?,
    phishingReport: PhishingScanReport?,
    routerReport: RouterCheckReport?,
    wolMessage: String?,
    speedMeterRunning: Boolean,
    onBack: () -> Unit,
    onRunSelfTest: () -> Unit,
    onRunFullSecurityScan: () -> Unit = {},
    onRunPostureAudit: () -> Unit = {},
    onScanAppThreats: (Boolean) -> Unit = {},
    onPickApkToScan: () -> Unit = {},
    onOpenSettingsAction: (String) -> Unit = {},
    onOpenAppInfo: (String) -> Unit = {},
    onToggleRealtimeAppScan: (Boolean) -> Unit = {},
    onTogglePostureAlerts: (Boolean) -> Unit = {},
    onSelectProfile: (NetworkProfile) -> Unit,
    onActivateLockdown: () -> Unit,
    onSnoozeMinutes: (Int) -> Unit,
    onToggleHedgedDoh: (Boolean) -> Unit,
    onToggleDotFallback: (Boolean) -> Unit,
    onToggleCaptiveAutoPause: (Boolean) -> Unit,
    onToggleAutoOpen: (Boolean) -> Unit = {},
    onToggleAutoBoot: (Boolean) -> Unit,
    onToggleDualLinkDl: (Boolean) -> Unit,
    onToggleBiometric: (Boolean) -> Unit,
    onToggleScreenshotShield: (Boolean) -> Unit,
    onToggleSpeedMeter: (Boolean) -> Unit,
    onOpenVpnSettings: () -> Unit,
    onOpenUsageAccess: () -> Unit,
    onLoadUsage: (Int) -> Unit,
    onBlockApp: (String) -> Unit,
    onScanBle: () -> Unit,
    onScanPhishing: (String) -> Unit,
    onSendWol: (String) -> Unit,
    onCheckRouter: () -> Unit,
    onClearIds: () -> Unit,
    onExportHtmlReport: () -> Unit,
    onExportEncryptedBackup: (String) -> Unit,
    onImportEncryptedBackup: (String, String) -> Result<String>,
    onShareWireGuardTemplate: (String) -> Unit
) {
    var linkInput by remember { mutableStateOf("") }
    var wolMac by remember { mutableStateOf("") }
    var wgEndpoint by remember { mutableStateOf("") }
    var showEncryptDialog by remember { mutableStateOf(false) }
    var showDecryptDialog by remember { mutableStateOf(false) }
    var backupMsg by remember { mutableStateOf<String?>(null) }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .background(GuardColors.Background),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Header
        item {
            Row(verticalAlignment = Alignment.CenterVertically) {
                IconButton(onClick = onBack) {
                    Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Back", tint = GuardColors.TextPrimary)
                }
                Column(modifier = Modifier.weight(1f)) {
                    Text("OneGuard Pro Suite", color = GuardColors.TextPrimary, fontSize = 21.sp, fontWeight = FontWeight.ExtraBold)
                    Text("Autonomous posture, app threat, APK, bonding & privacy suite", color = GuardColors.TextSecondary, fontSize = 11.sp)
                }
                IconButton(onClick = onExportHtmlReport) {
                    Icon(Icons.Rounded.Share, contentDescription = "Export HTML audit report", tint = GuardColors.Info)
                }
            }
        }

        // 0. Unified Autonomous Security Suite Scan (v1.8.0)
        item {
            GlassCard(borderColor = GuardColors.Info.copy(alpha = 0.55f)) {
                Text("Autonomous Security Suite", color = GuardColors.TextPrimary, fontSize = 14.sp, fontWeight = FontWeight.Bold)
                Text(
                    "Local zero-telemetry checks covering OS hardening, app permissions, sideloaded APKs, and coexisting suites (AVG, Bitdefender, Kaspersky, McAfee, Norton). Complements Google Play Protect.",
                    color = GuardColors.TextMuted,
                    fontSize = 10.sp
                )
                Spacer(Modifier.height(8.dp))
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = onRunFullSecurityScan,
                        enabled = !fullScanning,
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Info, contentColor = GuardColors.Background)
                    ) {
                        if (fullScanning) CircularProgressIndicator(modifier = Modifier.size(15.dp), strokeWidth = 2.dp, color = GuardColors.Background)
                        else Text("Run Full Security Scan", fontWeight = FontWeight.Bold, fontSize = 12.sp)
                    }
                    OutlinedButton(
                        onClick = onPickApkToScan,
                        enabled = !apkScanning,
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, GuardColors.Safe)
                    ) {
                        if (apkScanning) CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp, color = GuardColors.Safe)
                        else Text("Scan APK", color = GuardColors.Safe, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                    }
                }
                Spacer(Modifier.height(6.dp))
                SuiteToggle(
                    "Real-Time App Install Scanner",
                    "Auto-inspects newly installed/updated apps and alerts on risky combos",
                    config.realtimeAppScanEnabled,
                    onToggleRealtimeAppScan
                )
                SuiteToggle(
                    "Posture Regression Alerts",
                    "Warns when critical OS settings (lock screen, root, patch) need attention",
                    config.postureAlertsEnabled,
                    onTogglePostureAlerts
                )
                if (fullScanSummary != null) {
                    Spacer(Modifier.height(6.dp))
                    HorizontalDivider(color = GuardColors.Border)
                    Spacer(Modifier.height(6.dp))
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text("Unified Security Score", color = GuardColors.TextPrimary, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                        RiskBadge(
                            "${fullScanSummary.grade} (${fullScanSummary.overallScore}/100)",
                            when {
                                fullScanSummary.overallScore >= 80 -> RiskLevel.SAFE
                                fullScanSummary.overallScore >= 55 -> RiskLevel.WARNING
                                else -> RiskLevel.CRITICAL
                            }
                        )
                    }
                    Text(
                        "${fullScanSummary.totalAppsScanned} apps scanned · ${fullScanSummary.highRiskApps} critical · ${fullScanSummary.warningApps} warnings · ${fullScanSummary.postureIssues} OS checks · ${fullScanSummary.detectedSuitesCount} coexisting suite(s)",
                        color = GuardColors.TextSecondary,
                        fontSize = 10.sp
                    )
                } else if (config.lastFullScanAtMs > 0L) {
                    Text("Last full scan: ${NetUtils.formatDateTime(config.lastFullScanAtMs)}", color = GuardColors.TextMuted, fontSize = 10.sp)
                }
            }
        }

        // 0b. APK Pre-Install Scan Result (if run)
        if (apkScanReport != null) {
            item {
                GlassCard(borderColor = riskColor(apkScanReport.level).copy(alpha = 0.6f)) {
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text("APK Scan: ${apkScanReport.fileName}", color = GuardColors.TextPrimary, fontSize = 12.sp, fontWeight = FontWeight.Bold, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                        Spacer(Modifier.width(6.dp))
                        RiskBadge("${apkScanReport.level.name} ${apkScanReport.riskScore}", apkScanReport.level)
                    }
                    if (!apkScanReport.error.isNullOrBlank()) {
                        Text(apkScanReport.error, color = GuardColors.Warning, fontSize = 11.sp)
                    } else {
                        KeyValueRow("Package", "${apkScanReport.packageName} (${apkScanReport.versionName.ifBlank { "—" }})")
                        KeyValueRow("SHA-256", apkScanReport.sha256.take(24) + "…")
                        KeyValueRow("Certificate", if (apkScanReport.isDebugSigned) "Debug Signed (Caution)" else "Release Signed")
                        if (apkScanReport.reasons.isEmpty()) {
                            Text("No high-risk heuristic permission combos found.", color = GuardColors.Safe, fontSize = 11.sp)
                        } else {
                            apkScanReport.reasons.forEach { r ->
                                Text("• $r", color = GuardColors.TextSecondary, fontSize = 11.sp)
                            }
                        }
                    }
                }
            }
        }

        // 0c. Device Security Posture & Coexisting Suites
        item {
            GlassCard {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Device Security Posture", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                        Text("Lock screen, patch age, ADB, root check, VPN slot & AV suites", color = GuardColors.TextMuted, fontSize = 10.sp)
                    }
                    OutlinedButton(
                        onClick = onRunPostureAudit,
                        enabled = !postureScanning,
                        shape = RoundedCornerShape(9.dp),
                        border = BorderStroke(1.dp, GuardColors.Info),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                    ) {
                        if (postureScanning) CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp, color = GuardColors.Info)
                        else Text("Audit", color = GuardColors.Info, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                    }
                }
                if (postureReport != null) {
                    Spacer(Modifier.height(6.dp))
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text("OS Hardening Grade", color = GuardColors.TextSecondary, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                        RiskBadge("${postureReport.grade} (${postureReport.score}/100)", if (postureReport.score >= 80) RiskLevel.SAFE else if (postureReport.score >= 55) RiskLevel.WARNING else RiskLevel.CRITICAL)
                    }
                    Spacer(Modifier.height(4.dp))
                    postureReport.checks.forEach { chk ->
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(vertical = 3.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Text(chk.title, color = GuardColors.TextPrimary, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                                    RiskBadge(chk.statusText, chk.level)
                                }
                                Text(chk.detail, color = GuardColors.TextMuted, fontSize = 10.sp)
                            }
                            if (chk.settingsAction != null && chk.level != RiskLevel.SAFE) {
                                TextButton(onClick = { onOpenSettingsAction(chk.settingsAction) }) {
                                    Text("Fix", color = GuardColors.Info, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                                }
                            }
                        }
                    }
                }
            }
        }

        // 0d. Installed App Heuristic Threat Scanner
        item {
            GlassCard {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("App Threat & Permission Scanner", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                        Text("Checks sideload source, debug certs & risky permission combos", color = GuardColors.TextMuted, fontSize = 10.sp)
                    }
                    OutlinedButton(
                        onClick = { onScanAppThreats(false) },
                        enabled = !appThreatScanning,
                        shape = RoundedCornerShape(9.dp),
                        border = BorderStroke(1.dp, GuardColors.Warning),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                    ) {
                        if (appThreatScanning) CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp, color = GuardColors.Warning)
                        else Text("Scan Apps", color = GuardColors.Warning, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                    }
                }
                if (appThreats.isNotEmpty()) {
                    val flagged = appThreats.filter { it.level == RiskLevel.CRITICAL || it.level == RiskLevel.WARNING }
                    val suites = appThreats.filter { it.securitySuiteBrand != null }
                    Spacer(Modifier.height(6.dp))
                    Text(
                        "${appThreats.size} user apps checked · ${flagged.size} flagged · ${suites.size} security suite(s)",
                        color = if (flagged.isEmpty()) GuardColors.Safe else GuardColors.Warning,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    if (flagged.isEmpty()) {
                        Text("No warning or critical heuristic combinations detected among user apps.", color = GuardColors.TextSecondary, fontSize = 10.sp)
                    } else {
                        flagged.take(10).forEach { item ->
                            Spacer(Modifier.height(4.dp))
                            HorizontalDivider(color = GuardColors.Border)
                            Spacer(Modifier.height(4.dp))
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                        Text(item.appName, color = GuardColors.TextPrimary, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false))
                                        RiskBadge("${item.level.name} ${item.riskScore}", item.level)
                                    }
                                    Text("${item.installerLabel} · cert ${item.certSha256Short}", color = GuardColors.TextMuted, fontSize = 9.sp)
                                    item.reasons.take(2).forEach { r ->
                                        Text("• $r", color = GuardColors.TextSecondary, fontSize = 10.sp)
                                    }
                                }
                                Column(horizontalAlignment = Alignment.End) {
                                    TextButton(onClick = { onOpenAppInfo(item.packageName) }, contentPadding = PaddingValues(horizontal = 6.dp, vertical = 2.dp)) {
                                        Text("Inspect", color = GuardColors.Info, fontSize = 10.sp)
                                    }
                                    TextButton(onClick = { onBlockApp(item.packageName) }, contentPadding = PaddingValues(horizontal = 6.dp, vertical = 2.dp)) {
                                        Text("Block", color = GuardColors.Critical, fontSize = 10.sp)
                                    }
                                }
                            }
                        }
                    }
                    if (suites.isNotEmpty()) {
                        Spacer(Modifier.height(6.dp))
                        Text(
                            "Coexisting suites: ${suites.map { it.securitySuiteBrand }.distinct().joinToString(", ")} (kept untouched)",
                            color = GuardColors.Info,
                            fontSize = 10.sp
                        )
                    }
                }
            }
        }

        // 1. One-Tap Self-Test & Panic Lockdown
        item {
            GlassCard(borderColor = GuardColors.Safe.copy(alpha = 0.5f)) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = onRunSelfTest,
                        enabled = !selfTestLoading,
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Safe, contentColor = GuardColors.Background)
                    ) {
                        if (selfTestLoading) CircularProgressIndicator(modifier = Modifier.size(15.dp), strokeWidth = 2.dp, color = GuardColors.Background)
                        else Text("Shield Self-Test", fontWeight = FontWeight.Bold, fontSize = 12.sp)
                    }
                    Button(
                        onClick = onActivateLockdown,
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Critical, contentColor = GuardColors.TextPrimary)
                    ) {
                        Icon(Icons.Rounded.Lock, contentDescription = null, modifier = Modifier.size(15.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Lockdown", fontWeight = FontWeight.Bold, fontSize = 12.sp)
                    }
                }
                if (selfTestReport != null) {
                    Spacer(Modifier.height(8.dp))
                    HorizontalDivider(color = GuardColors.Border)
                    Spacer(Modifier.height(6.dp))
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text("Live Protection Grade", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                        RiskBadge("${selfTestReport.grade} (${selfTestReport.score}/100)", if (selfTestReport.score >= 80) RiskLevel.SAFE else if (selfTestReport.score >= 55) RiskLevel.WARNING else RiskLevel.CRITICAL)
                    }
                    Spacer(Modifier.height(4.dp))
                    selfTestReport.checks.forEach { c ->
                        Row(modifier = Modifier.padding(vertical = 2.dp), verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                imageVector = if (c.passed) Icons.Rounded.CheckCircle else Icons.Rounded.Error,
                                contentDescription = null,
                                tint = riskColor(c.level),
                                modifier = Modifier.size(14.dp)
                            )
                            Spacer(Modifier.width(6.dp))
                            Text("${c.name}: ${c.detail}", color = GuardColors.TextSecondary, fontSize = 11.sp, maxLines = 2)
                        }
                    }
                }
            }
        }

        // 2. Link Health & Dual-Link Watchdog
        item {
            GlassCard(borderColor = riskColor(linkHealth.statusLevel).copy(alpha = 0.5f)) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Text("Link Health & Dual-Link Watchdog", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                    RiskBadge(if (linkHealth.dualLinkReady) "DUAL-LINK" else if (linkHealth.validated) "OK" else "CHECK", linkHealth.statusLevel)
                }
                Spacer(Modifier.height(4.dp))
                Text(linkHealth.statusText, color = riskColor(linkHealth.statusLevel), fontSize = 12.sp)
                KeyValueRow("Active Transport", linkHealth.activeTransport)
                KeyValueRow("Wi-Fi / Cellular Ready", "${if (linkHealth.wifiAvailable) "Yes" else "No"} / ${if (linkHealth.cellularAvailable) "Yes" else "No"}")
                if (linkHealth.outages.isNotEmpty()) {
                    Spacer(Modifier.height(4.dp))
                    Text("Recent Drops: ${linkHealth.outages.take(3).joinToString(" | ") { "${NetUtils.formatTime(it.timestampMs)} ${it.networkLabel}" }}", color = GuardColors.TextMuted, fontSize = 10.sp)
                }
            }
        }

        // 3. Network Profiles + AdBlock Snooze
        item {
            GlassCard {
                Text("Auto-Switching Network Profiles", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(6.dp))
                Row(modifier = Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    NetworkProfile.entries.forEach { p ->
                        FilterChip(
                            selected = config.networkProfile == p,
                            onClick = { onSelectProfile(p) },
                            label = { Text(p.label, fontSize = 11.sp) },
                            colors = FilterChipDefaults.filterChipColors(selectedContainerColor = GuardColors.SafeBg, selectedLabelColor = GuardColors.Safe)
                        )
                    }
                }
                Text(config.networkProfile.description, color = GuardColors.TextMuted, fontSize = 10.sp)
                Spacer(Modifier.height(8.dp))
                Text("Temporary AdBlock Snooze", color = GuardColors.TextSecondary, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf(5 to "5 min", 15 to "15 min", 0 to "Resume").forEach { (mins, lbl) ->
                        OutlinedButton(
                            onClick = { onSnoozeMinutes(mins) },
                            shape = RoundedCornerShape(8.dp),
                            border = BorderStroke(1.dp, GuardColors.BorderBright),
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                        ) { Text(lbl, color = GuardColors.Info, fontSize = 11.sp) }
                    }
                }
            }
        }

        // 4. Advanced Engine & Security Controls
        item {
            GlassCard {
                Text("Traffic Control, Privacy & Lock Settings", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(6.dp))
                SuiteToggle("Hedged DoH Racing", "Races 2 encrypted resolvers simultaneously for fastest DNS", config.hedgedDohEnabled, onToggleHedgedDoh)
                SuiteToggle("DoT Fallback (Port 853)", "Switches to DNS-over-TLS if DoH is blocked", config.dotFallbackEnabled, onToggleDotFallback)
                SuiteToggle("Captive Portal Auto-Pause", "Lets hotel/cafe login pages load cleanly", config.captiveAutoPauseEnabled, onToggleCaptiveAutoPause)
                SuiteToggle("Dual-Link Turbo Downloads", "Splits Range downloads across Wi-Fi + active 5G/4G", config.dualLinkDownloadEnabled, onToggleDualLinkDl)
                SuiteToggle("Auto-Start Shield on App Open", "Turns protection on automatically when OneGuard opens (default ON)", config.autoStartOnAppOpen, onToggleAutoOpen)
                SuiteToggle("Auto-Start Shield on Boot", "Restarts protection after reboot/update", config.autoStartOnBoot, onToggleAutoBoot)
                SuiteToggle("Live Speed Meter Notification", "Shows live ↓/↑ KB/s or Mbps in status bar", speedMeterRunning, onToggleSpeedMeter)
                SuiteToggle("Biometric Fingerprint Lock", "Require fingerprint to open OneGuard", config.biometricLockEnabled, onToggleBiometric)
                SuiteToggle("Screenshot Shield (FLAG_SECURE)", "Blocks screenshots & recent-app previews", config.screenshotShieldEnabled, onToggleScreenshotShield)
                Spacer(Modifier.height(6.dp))
                OutlinedButton(
                    onClick = onOpenVpnSettings,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(9.dp),
                    border = BorderStroke(1.dp, GuardColors.Info)
                ) { Text("Open ColorOS Always-On VPN Settings", color = GuardColors.Info, fontSize = 11.sp, fontWeight = FontWeight.Bold) }
            }
        }

        // 5. Privacy Scorecard & IDS Anomalies
        item {
            GlassCard {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Text("Privacy Scorecard", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                    RiskBadge("SCORE ${privacyScorecard.score}/100", if (privacyScorecard.score >= 75) RiskLevel.SAFE else RiskLevel.WARNING)
                }
                Spacer(Modifier.height(4.dp))
                Text("Ads: ${privacyScorecard.adHits} · Trackers: ${privacyScorecard.trackerHits} · Telemetry: ${privacyScorecard.telemetryHits} · Malware: ${privacyScorecard.malwareHits}", color = GuardColors.TextSecondary, fontSize = 11.sp)
                Spacer(Modifier.height(8.dp))
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Text("IDS Anomalies (${idsAnomalies.size})", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                    if (idsAnomalies.isNotEmpty()) TextButton(onClick = onClearIds) { Text("Clear", fontSize = 11.sp, color = GuardColors.TextMuted) }
                }
                if (idsAnomalies.isEmpty()) {
                    Text("No bursts, DGA domains, or raw-IP port anomalies detected.", color = GuardColors.Safe, fontSize = 11.sp)
                } else {
                    idsAnomalies.take(6).forEach { a ->
                        Column(modifier = Modifier.padding(vertical = 3.dp)) {
                            Text("${a.title} · ${a.target}", color = riskColor(a.level), fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                            Text("${NetUtils.formatTime(a.timestampMs)} — ${a.detail}", color = GuardColors.TextMuted, fontSize = 10.sp)
                        }
                    }
                }
            }
        }

        // 6. Phishing & Scam Link Scanner
        item {
            GlassCard {
                Text("Phishing & Scam Link Guard", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                Text("Also available anytime via Android Share → \"Scan with OneGuard\".", color = GuardColors.TextMuted, fontSize = 10.sp)
                Spacer(Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = linkInput, onValueChange = { linkInput = it },
                        placeholder = { Text("Paste suspicious URL or SMS link…", fontSize = 11.sp) },
                        singleLine = true, modifier = Modifier.weight(1f), shape = RoundedCornerShape(10.dp),
                        colors = OutlinedTextFieldDefaults.colors(focusedBorderColor = GuardColors.Info, unfocusedBorderColor = GuardColors.Border, focusedTextColor = GuardColors.TextPrimary, unfocusedTextColor = GuardColors.TextPrimary)
                    )
                    Button(onClick = { if (linkInput.isNotBlank()) onScanPhishing(linkInput) }, shape = RoundedCornerShape(10.dp), colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Info, contentColor = GuardColors.Background)) {
                        Text("Scan", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    }
                }
                phishingReport?.let { pr ->
                    Spacer(Modifier.height(8.dp))
                    RiskBadge("RISK ${pr.riskScore}/100 · ${pr.verdict}", pr.level)
                    pr.findings.take(3).forEach { f -> Spacer(Modifier.height(4.dp)); FindingRow(f) }
                }
            }
        }

        // 7. Per-App Data Usage Auditor
        item {
            GlassCard {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Text("Per-App Data Usage (7d)", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                    if (!hasUsageAccess) {
                        OutlinedButton(onClick = onOpenUsageAccess, shape = RoundedCornerShape(8.dp), border = BorderStroke(1.dp, GuardColors.Warning)) {
                            Text("Grant Access", color = GuardColors.Warning, fontSize = 11.sp)
                        }
                    } else {
                        OutlinedButton(onClick = { onLoadUsage(7) }, shape = RoundedCornerShape(8.dp), border = BorderStroke(1.dp, GuardColors.Info)) {
                            Text("Refresh", color = GuardColors.Info, fontSize = 11.sp)
                        }
                    }
                }
                if (appUsage.isNotEmpty()) {
                    Spacer(Modifier.height(6.dp))
                    appUsage.take(6).forEach { u ->
                        Row(modifier = Modifier.fillMaxWidth().padding(vertical = 3.dp), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(u.appName, color = GuardColors.TextPrimary, fontSize = 12.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                Text("Wi-Fi ${"%.1f".format(u.wifiBytes / 1_048_576.0)} MB · Cell ${"%.1f".format(u.mobileBytes / 1_048_576.0)} MB", color = GuardColors.TextMuted, fontSize = 10.sp)
                            }
                            TextButton(onClick = { onBlockApp(u.packageName) }) { Text("Block", color = GuardColors.Critical, fontSize = 11.sp) }
                        }
                    }
                }
            }
        }

        // 8. BLE Nearby Tracker Scanner
        item {
            GlassCard {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("BLE Tracker Heuristic Scanner", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                        Text("Detects AirTag/FindMy, SmartTag, Tile & Google FMD beacons.", color = GuardColors.TextMuted, fontSize = 10.sp)
                    }
                    Button(onClick = onScanBle, enabled = !bleScanning, shape = RoundedCornerShape(9.dp), colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Info, contentColor = GuardColors.Background)) {
                        if (bleScanning) CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp, color = GuardColors.Background)
                        else Text("Scan", fontSize = 11.sp, fontWeight = FontWeight.Bold)
                    }
                }
                if (!bleMessage.isNullOrBlank()) Text(bleMessage, color = GuardColors.Warning, fontSize = 11.sp)
                bleTrackers.take(6).forEach { t ->
                    Row(modifier = Modifier.fillMaxWidth().padding(vertical = 2.dp), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text("${t.vendorHint} (${t.address.takeLast(8)}) ×${t.seenCount}", color = if (t.isSuspicious) GuardColors.Critical else GuardColors.TextSecondary, fontSize = 11.sp)
                        Text("${t.rssi} dBm", color = GuardColors.Info, fontSize = 11.sp)
                    }
                }
            }
        }

        // 9. Wake-on-LAN & Router Security Check
        item {
            GlassCard {
                Text("Wake-on-LAN & Router Quick-Check", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = wolMac, onValueChange = { wolMac = it },
                        placeholder = { Text("AA:BB:CC:DD:EE:FF", fontSize = 11.sp) },
                        singleLine = true, modifier = Modifier.weight(1f), shape = RoundedCornerShape(10.dp),
                        colors = OutlinedTextFieldDefaults.colors(focusedBorderColor = GuardColors.Safe, unfocusedBorderColor = GuardColors.Border, focusedTextColor = GuardColors.TextPrimary, unfocusedTextColor = GuardColors.TextPrimary)
                    )
                    Button(onClick = { onSendWol(wolMac) }, shape = RoundedCornerShape(10.dp), colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Safe, contentColor = GuardColors.Background)) {
                        Text("Wake", fontSize = 11.sp, fontWeight = FontWeight.Bold)
                    }
                }
                if (!wolMessage.isNullOrBlank()) Text(wolMessage, color = GuardColors.Info, fontSize = 11.sp)
                Spacer(Modifier.height(6.dp))
                OutlinedButton(onClick = onCheckRouter, modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(9.dp), border = BorderStroke(1.dp, GuardColors.BorderBright)) {
                    Text("Run Router Security Check", color = GuardColors.TextPrimary, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                }
                routerReport?.let { rr ->
                    Spacer(Modifier.height(6.dp))
                    RiskBadge("${rr.gatewayIp} · ${rr.level.name}", rr.level)
                    Text(rr.summary, color = GuardColors.TextSecondary, fontSize = 11.sp)
                }
            }
        }

        // 10. WireGuard Bonding Blueprint + Encrypted Backup + HTML Report
        item {
            GlassCard {
                Text("Self-Hosted Bonding Blueprint (WireGuard)", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                Text("Generate a clean config template for your own home Pi / VPS bonding server.", color = GuardColors.TextMuted, fontSize = 10.sp)
                Spacer(Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = wgEndpoint, onValueChange = { wgEndpoint = it },
                        placeholder = { Text("home.dyndns.org:51820", fontSize = 11.sp) },
                        singleLine = true, modifier = Modifier.weight(1f), shape = RoundedCornerShape(10.dp),
                        colors = OutlinedTextFieldDefaults.colors(focusedBorderColor = GuardColors.Info, unfocusedBorderColor = GuardColors.Border, focusedTextColor = GuardColors.TextPrimary, unfocusedTextColor = GuardColors.TextPrimary)
                    )
                    OutlinedButton(onClick = { onShareWireGuardTemplate(WireGuardBlueprint.generateClientConfig(wgEndpoint) + "\n\n" + WireGuardBlueprint.generateServerChecklist()) }, shape = RoundedCornerShape(9.dp), border = BorderStroke(1.dp, GuardColors.Info)) {
                        Text("Export", color = GuardColors.Info, fontSize = 11.sp)
                    }
                }
                Spacer(Modifier.height(10.dp))
                Text("AES-256-GCM Encrypted Rule Backup", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                Spacer(Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { showEncryptDialog = true }, modifier = Modifier.weight(1f), shape = RoundedCornerShape(9.dp), border = BorderStroke(1.dp, GuardColors.Safe)) {
                        Text("Encrypt Export", color = GuardColors.Safe, fontSize = 11.sp)
                    }
                    OutlinedButton(onClick = { showDecryptDialog = true }, modifier = Modifier.weight(1f), shape = RoundedCornerShape(9.dp), border = BorderStroke(1.dp, GuardColors.Info)) {
                        Text("Decrypt Restore", color = GuardColors.Info, fontSize = 11.sp)
                    }
                }
                if (!backupMsg.isNullOrBlank()) Text(backupMsg!!, color = GuardColors.Info, fontSize = 11.sp)
                Spacer(Modifier.height(8.dp))
                Button(onClick = onExportHtmlReport, modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(9.dp), colors = ButtonDefaults.buttonColors(containerColor = GuardColors.SurfaceElevated, contentColor = GuardColors.TextPrimary)) {
                    Text("Export Shareable HTML Audit Report", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                }
            }
        }

        item { Spacer(Modifier.height(16.dp)) }
    }

    if (showEncryptDialog) {
        var pw by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showEncryptDialog = false },
            containerColor = GuardColors.Surface,
            title = { Text("Encrypt Backup (AES-256-GCM)", color = GuardColors.TextPrimary, fontWeight = FontWeight.Bold) },
            text = {
                OutlinedTextField(
                    value = pw, onValueChange = { pw = it },
                    label = { Text("Passphrase (min 6 chars)") },
                    visualTransformation = PasswordVisualTransformation(), singleLine = true
                )
            },
            confirmButton = {
                Button(onClick = {
                    if (pw.length >= 6) { onExportEncryptedBackup(pw); showEncryptDialog = false }
                }) { Text("Export") }
            },
            dismissButton = { TextButton(onClick = { showEncryptDialog = false }) { Text("Cancel") } }
        )
    }

    if (showDecryptDialog) {
        var blob by remember { mutableStateOf("") }
        var pw by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showDecryptDialog = false },
            containerColor = GuardColors.Surface,
            title = { Text("Restore Encrypted Backup", color = GuardColors.TextPrimary, fontWeight = FontWeight.Bold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(value = blob, onValueChange = { blob = it }, label = { Text("Paste backup text") }, minLines = 3, maxLines = 5)
                    OutlinedTextField(value = pw, onValueChange = { pw = it }, label = { Text("Passphrase") }, visualTransformation = PasswordVisualTransformation(), singleLine = true)
                }
            },
            confirmButton = {
                Button(onClick = {
                    val res = onImportEncryptedBackup(blob, pw)
                    backupMsg = res.getOrElse { it.message ?: "Restore failed" }
                    showDecryptDialog = false
                }) { Text("Restore") }
            },
            dismissButton = { TextButton(onClick = { showDecryptDialog = false }) { Text("Cancel") } }
        )
    }
}

@Composable
private fun SuiteToggle(title: String, subtitle: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(
        modifier = Modifier.fillMaxWidth().padding(vertical = 3.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(title, color = GuardColors.TextPrimary, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
            Text(subtitle, color = GuardColors.TextMuted, fontSize = 10.sp)
        }
        Spacer(Modifier.width(8.dp))
        Switch(
            checked = checked,
            onCheckedChange = onChange,
            colors = SwitchDefaults.colors(checkedThumbColor = GuardColors.Background, checkedTrackColor = GuardColors.Safe)
        )
    }
}
