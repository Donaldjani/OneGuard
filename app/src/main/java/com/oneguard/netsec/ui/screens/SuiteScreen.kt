package com.oneguard.netsec.ui.screens

import android.net.Uri
import android.provider.Settings
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.DeleteForever
import androidx.compose.material.icons.rounded.Error
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.Psychology
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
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
import com.oneguard.netsec.data.AdaptiveModelStats
import com.oneguard.netsec.data.AdaptiveSensitivity
import com.oneguard.netsec.data.ApkScanReport
import com.oneguard.netsec.data.AppDataUsageItem
import com.oneguard.netsec.data.AppThreatItem
import com.oneguard.netsec.data.BleTrackerItem
import com.oneguard.netsec.data.DevicePostureReport
import com.oneguard.netsec.data.DeviceTelemetry
import com.oneguard.netsec.data.DomainRiskEvaluation
import com.oneguard.netsec.data.FullSuiteScanSummary
import com.oneguard.netsec.data.IdsAnomaly
import com.oneguard.netsec.data.JunkScanReport
import com.oneguard.netsec.data.LinkHealthSnapshot
import com.oneguard.netsec.data.NetworkProfile
import com.oneguard.netsec.data.OptimizerProfile
import com.oneguard.netsec.data.PhishingScanReport
import com.oneguard.netsec.data.PrivacyScorecard
import com.oneguard.netsec.data.RiskLevel
import com.oneguard.netsec.data.RouterCheckReport
import com.oneguard.netsec.data.ShieldSelfTestReport
import com.oneguard.netsec.data.ShredFileResult
import com.oneguard.netsec.data.ShredMode
import com.oneguard.netsec.security.SecureFileShredder
import com.oneguard.netsec.security.WireGuardBlueprint
import com.oneguard.netsec.ui.GuardConfigUiState
import com.oneguard.netsec.ui.components.GlassCard
import com.oneguard.netsec.ui.components.KeyValueRow
import com.oneguard.netsec.ui.components.RiskBadge
import com.oneguard.netsec.ui.components.SectionHeader
import com.oneguard.netsec.ui.components.SegmentedTabs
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
    deviceTelemetry: DeviceTelemetry = DeviceTelemetry(),
    optimizeMessage: String? = null,
    optimizing: Boolean = false,
    shredResults: List<ShredFileResult> = emptyList(),
    pendingShredUris: List<Uri> = emptyList(),
    shredding: Boolean = false,
    shredMessage: String? = null,
    junkReport: JunkScanReport? = null,
    junkScanning: Boolean = false,
    adaptiveStats: AdaptiveModelStats = AdaptiveModelStats(),
    adaptiveEval: DomainRiskEvaluation? = null,
    trainingRunning: Boolean = false,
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
    onSetShredMode: (ShredMode) -> Unit = {},
    onPickFilesToShred: () -> Unit = {},
    onPickFolderForJunk: () -> Unit = {},
    onQueueShredUris: (List<Uri>) -> Unit = {},
    onConfirmPendingShred: () -> Unit = {},
    onCancelPendingShred: () -> Unit = {},
    onShredCacheAndLogs: (Boolean) -> Unit = {},
    onApplyOptimizerProfile: (OptimizerProfile) -> Unit = {},
    onRefreshTelemetry: () -> Unit = {},
    onRunDeepOptimize: () -> Unit = {},
    onSetAdaptiveSensitivity: (AdaptiveSensitivity) -> Unit = {},
    onToggleAutoTrain: (Boolean) -> Unit = {},
    onTrainModelNow: () -> Unit = {},
    onEvaluateDomainAdaptive: (String) -> Unit = {},
    onTrainDomainFeedback: (String, Boolean) -> Unit = { _, _ -> },
    onExportAdaptiveModel: () -> Unit = {},
    onResetAdaptiveModel: () -> Unit = {},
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
    var suiteTab by remember { mutableIntStateOf(0) }
    var linkInput by remember { mutableStateOf("") }
    var wolMac by remember { mutableStateOf("") }
    var wgEndpoint by remember { mutableStateOf("") }
    var trainInput by remember { mutableStateOf("") }
    var showEncryptDialog by remember { mutableStateOf(false) }
    var showDecryptDialog by remember { mutableStateOf(false) }
    var showCacheWipeDialog by remember { mutableStateOf(false) }
    var showResetModelDialog by remember { mutableStateOf(false) }
    var backupMsg by remember { mutableStateOf<String?>(null) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(GuardColors.Background)
    ) {
        // Header + 4-tab Command Center bar
        Column(modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                IconButton(onClick = onBack) {
                    Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Back", tint = GuardColors.TextPrimary)
                }
                Column(modifier = Modifier.weight(1f)) {
                    Text("Security Command Center", color = GuardColors.TextPrimary, fontSize = 20.sp, fontWeight = FontWeight.ExtraBold)
                    Text("v1.9 · Defense, Shredder, Optimizer & Adaptive AI", color = GuardColors.TextSecondary, fontSize = 11.sp)
                }
                IconButton(onClick = onExportHtmlReport) {
                    Icon(Icons.Rounded.Share, contentDescription = "Export HTML audit report", tint = GuardColors.Info)
                }
            }
            Spacer(Modifier.height(8.dp))
            SegmentedTabs(
                tabs = listOf("Command", "Shred", "Optimize", "AI Train"),
                selectedIndex = suiteTab,
                onSelect = { suiteTab = it }
            )
        }

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, bottom = 20.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            when (suiteTab) {
                // ==================== TAB 0: COMMAND CENTER ====================
                0 -> {
                    item {
                        GlassCard(borderColor = GuardColors.Info.copy(alpha = 0.55f)) {
                            Text("Autonomous Defense Suite", color = GuardColors.TextPrimary, fontSize = 14.sp, fontWeight = FontWeight.Bold)
                            Text(
                                "Zero-telemetry local posture, app permissions, APK inspection & coexisting suite awareness (AVG, Bitdefender, Kaspersky, McAfee, Norton). Complements Play Protect.",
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
                                    else Text("Full Security Scan", fontWeight = FontWeight.Bold, fontSize = 12.sp)
                                }
                                Button(
                                    onClick = onActivateLockdown,
                                    shape = RoundedCornerShape(10.dp),
                                    colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Critical, contentColor = GuardColors.TextPrimary)
                                ) {
                                    Icon(Icons.Rounded.Lock, contentDescription = null, modifier = Modifier.size(15.dp))
                                    Spacer(Modifier.width(4.dp))
                                    Text("Lockdown", fontWeight = FontWeight.Bold, fontSize = 12.sp)
                                }
                            }
                            if (fullScanSummary != null) {
                                Spacer(Modifier.height(8.dp))
                                HorizontalDivider(color = GuardColors.Border)
                                Spacer(Modifier.height(6.dp))
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                    Text("Unified Security Grade", color = GuardColors.TextPrimary, fontSize = 12.sp, fontWeight = FontWeight.Bold)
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
                                    "${fullScanSummary.totalAppsScanned} apps · ${fullScanSummary.highRiskApps} critical · ${fullScanSummary.warningApps} warnings · ${fullScanSummary.postureIssues} OS checks · ${fullScanSummary.detectedSuitesCount} coexisting suite(s)",
                                    color = GuardColors.TextSecondary,
                                    fontSize = 10.sp
                                )
                            } else if (config.lastFullScanAtMs > 0L) {
                                Spacer(Modifier.height(4.dp))
                                Text("Last full scan: ${NetUtils.formatDateTime(config.lastFullScanAtMs)}", color = GuardColors.TextMuted, fontSize = 10.sp)
                            }
                        }
                    }

                    // APK Pre-install Scanner & Self-Test
                    item {
                        GlassCard(borderColor = GuardColors.Safe.copy(alpha = 0.45f)) {
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                OutlinedButton(
                                    onClick = onPickApkToScan,
                                    enabled = !apkScanning,
                                    modifier = Modifier.weight(1f),
                                    shape = RoundedCornerShape(10.dp),
                                    border = BorderStroke(1.dp, GuardColors.Safe)
                                ) {
                                    if (apkScanning) CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp, color = GuardColors.Safe)
                                    else Text("Scan APK File", color = GuardColors.Safe, fontWeight = FontWeight.Bold, fontSize = 11.sp)
                                }
                                OutlinedButton(
                                    onClick = onRunSelfTest,
                                    enabled = !selfTestLoading,
                                    modifier = Modifier.weight(1f),
                                    shape = RoundedCornerShape(10.dp),
                                    border = BorderStroke(1.dp, GuardColors.Info)
                                ) {
                                    if (selfTestLoading) CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp, color = GuardColors.Info)
                                    else Text("Shield Self-Test", color = GuardColors.Info, fontWeight = FontWeight.Bold, fontSize = 11.sp)
                                }
                            }
                            if (apkScanReport != null) {
                                Spacer(Modifier.height(8.dp))
                                HorizontalDivider(color = GuardColors.Border)
                                Spacer(Modifier.height(6.dp))
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                    Text(apkScanReport.fileName, color = GuardColors.TextPrimary, fontSize = 12.sp, fontWeight = FontWeight.Bold, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                                    RiskBadge("${apkScanReport.level.name} ${apkScanReport.riskScore}", apkScanReport.level)
                                }
                                if (!apkScanReport.error.isNullOrBlank()) {
                                    Text(apkScanReport.error, color = GuardColors.Warning, fontSize = 10.sp)
                                } else {
                                    KeyValueRow("Package", "${apkScanReport.packageName} (${apkScanReport.versionName.ifBlank { "—" }})")
                                    KeyValueRow("SHA-256", apkScanReport.sha256.take(24) + "…")
                                    KeyValueRow("Signer", if (apkScanReport.isDebugSigned) "Debug Signed" else "Release Signed")
                                    apkScanReport.reasons.forEach { Text("• $it", color = GuardColors.TextSecondary, fontSize = 10.sp) }
                                }
                            }
                            if (selfTestReport != null) {
                                Spacer(Modifier.height(8.dp))
                                HorizontalDivider(color = GuardColors.Border)
                                Spacer(Modifier.height(6.dp))
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                    Text("Self-Test Grade", color = GuardColors.TextPrimary, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                                    RiskBadge("${selfTestReport.grade} (${selfTestReport.score}/100)", if (selfTestReport.score >= 80) RiskLevel.SAFE else if (selfTestReport.score >= 55) RiskLevel.WARNING else RiskLevel.CRITICAL)
                                }
                                selfTestReport.checks.forEach { c ->
                                    Row(modifier = Modifier.padding(vertical = 2.dp), verticalAlignment = Alignment.CenterVertically) {
                                        Icon(if (c.passed) Icons.Rounded.CheckCircle else Icons.Rounded.Error, contentDescription = null, tint = riskColor(c.level), modifier = Modifier.size(13.dp))
                                        Spacer(Modifier.width(5.dp))
                                        Text("${c.name}: ${c.detail}", color = GuardColors.TextSecondary, fontSize = 10.sp, maxLines = 2)
                                    }
                                }
                            }
                        }
                    }

                    // Device Security Posture Audit
                    item {
                        GlassCard {
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text("OS Security Posture & AV Suites", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                                    Text("Lock screen, patch age, ADB, root, VPN slot & coexisting AV", color = GuardColors.TextMuted, fontSize = 10.sp)
                                }
                                OutlinedButton(onClick = onRunPostureAudit, enabled = !postureScanning, shape = RoundedCornerShape(9.dp), border = BorderStroke(1.dp, GuardColors.Info), contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)) {
                                    if (postureScanning) CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp, color = GuardColors.Info)
                                    else Text("Audit", color = GuardColors.Info, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                                }
                            }
                            postureReport?.let { rep ->
                                Spacer(Modifier.height(6.dp))
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                    Text("Hardening Score", color = GuardColors.TextSecondary, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                                    RiskBadge("${rep.grade} (${rep.score}/100)", if (rep.score >= 80) RiskLevel.SAFE else if (rep.score >= 55) RiskLevel.WARNING else RiskLevel.CRITICAL)
                                }
                                rep.checks.forEach { chk ->
                                    Row(modifier = Modifier.fillMaxWidth().padding(vertical = 3.dp), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                        Column(modifier = Modifier.weight(1f)) {
                                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                                Text(chk.title, color = GuardColors.TextPrimary, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                                                RiskBadge(chk.statusText, chk.level)
                                            }
                                            Text(chk.detail, color = GuardColors.TextMuted, fontSize = 10.sp)
                                        }
                                        if (chk.settingsAction != null && chk.level != RiskLevel.SAFE) {
                                            TextButton(onClick = { onOpenSettingsAction(chk.settingsAction) }) { Text("Fix", color = GuardColors.Info, fontSize = 11.sp, fontWeight = FontWeight.Bold) }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Installed App Threat Scanner
                    item {
                        GlassCard {
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text("App Threat & Permission Audit", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                                    Text("Sideload source, debug certs & risky permission combos", color = GuardColors.TextMuted, fontSize = 10.sp)
                                }
                                OutlinedButton(onClick = { onScanAppThreats(false) }, enabled = !appThreatScanning, shape = RoundedCornerShape(9.dp), border = BorderStroke(1.dp, GuardColors.Warning), contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)) {
                                    if (appThreatScanning) CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp, color = GuardColors.Warning)
                                    else Text("Scan", color = GuardColors.Warning, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                                }
                            }
                            if (appThreats.isNotEmpty()) {
                                val flagged = appThreats.filter { it.level == RiskLevel.CRITICAL || it.level == RiskLevel.WARNING }
                                val suites = appThreats.filter { it.securitySuiteBrand != null }
                                Spacer(Modifier.height(6.dp))
                                Text("${appThreats.size} apps checked · ${flagged.size} flagged · ${suites.size} suite(s)", color = if (flagged.isEmpty()) GuardColors.Safe else GuardColors.Warning, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                                flagged.take(10).forEach { item ->
                                    Spacer(Modifier.height(4.dp))
                                    HorizontalDivider(color = GuardColors.Border)
                                    Row(modifier = Modifier.fillMaxWidth().padding(top = 4.dp), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                        Column(modifier = Modifier.weight(1f)) {
                                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                                Text(item.appName, color = GuardColors.TextPrimary, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false))
                                                RiskBadge("${item.level.name} ${item.riskScore}", item.level)
                                            }
                                            Text("${item.installerLabel} · cert ${item.certSha256Short}", color = GuardColors.TextMuted, fontSize = 9.sp)
                                            item.reasons.take(2).forEach { Text("• $it", color = GuardColors.TextSecondary, fontSize = 10.sp) }
                                        }
                                        Column(horizontalAlignment = Alignment.End) {
                                            TextButton(onClick = { onOpenAppInfo(item.packageName) }, contentPadding = PaddingValues(horizontal = 6.dp, vertical = 1.dp)) { Text("Inspect", color = GuardColors.Info, fontSize = 10.sp) }
                                            TextButton(onClick = { onBlockApp(item.packageName) }, contentPadding = PaddingValues(horizontal = 6.dp, vertical = 1.dp)) { Text("Block", color = GuardColors.Critical, fontSize = 10.sp) }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    // Granular Engine & Security Controls Matrix
                    item {
                        GlassCard {
                            Text("Master Control Matrix", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                            Spacer(Modifier.height(6.dp))
                            SuiteToggle("Real-Time App Install Scanner", "Auto-scans new/updated apps on install", config.realtimeAppScanEnabled, onToggleRealtimeAppScan)
                            SuiteToggle("Posture Regression Alerts", "Alerts on lock screen, root, or stale patch", config.postureAlertsEnabled, onTogglePostureAlerts)
                            SuiteToggle("Hedged DoH Racing", "Races selected encrypted resolvers simultaneously", config.hedgedDohEnabled, onToggleHedgedDoh)
                            SuiteToggle("DoT Fallback (Port 853)", "Switches to DNS-over-TLS if DoH is blocked", config.dotFallbackEnabled, onToggleDotFallback)
                            SuiteToggle("Captive Portal Auto-Pause", "Lets hotel/cafe logins load cleanly", config.captiveAutoPauseEnabled, onToggleCaptiveAutoPause)
                            SuiteToggle("Dual-Link Turbo Downloads", "Splits Range downloads across Wi-Fi + 5G/4G", config.dualLinkDownloadEnabled, onToggleDualLinkDl)
                            SuiteToggle("Auto-Start Shield on App Open", "Starts Shield automatically on launch", config.autoStartOnAppOpen, onToggleAutoOpen)
                            SuiteToggle("Auto-Start Shield on Boot", "Restarts after phone reboot", config.autoStartOnBoot, onToggleAutoBoot)
                            SuiteToggle("Biometric / PIN App Lock", "Require fingerprint to open OneGuard", config.biometricLockEnabled, onToggleBiometric)
                            SuiteToggle("Screenshot Shield (FLAG_SECURE)", "Block screenshots of logs & reports", config.screenshotShieldEnabled, onToggleScreenshotShield)
                            SuiteToggle("Live Speed Meter Notification", "Persistent KB/s & MB/s monitor", speedMeterRunning, onToggleSpeedMeter)
                            Spacer(Modifier.height(6.dp))
                            OutlinedButton(onClick = onOpenVpnSettings, modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(9.dp), border = BorderStroke(1.dp, GuardColors.BorderBright)) {
                                Text("Open Android Always-On VPN Settings", color = GuardColors.Info, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                            }
                        }
                    }

                    // Link Health + Network Profiles + Snooze
                    item {
                        GlassCard(borderColor = riskColor(linkHealth.statusLevel).copy(alpha = 0.45f)) {
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                Text("Network Profiles & Link Watchdog", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                                RiskBadge(if (linkHealth.dualLinkReady) "DUAL-LINK" else if (linkHealth.validated) "OK" else "CHECK", linkHealth.statusLevel)
                            }
                            Text(linkHealth.statusText, color = riskColor(linkHealth.statusLevel), fontSize = 11.sp)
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
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                listOf(5 to "Snooze 5m", 15 to "Snooze 15m", 0 to "Resume").forEach { (mins, lbl) ->
                                    OutlinedButton(onClick = { onSnoozeMinutes(mins) }, shape = RoundedCornerShape(8.dp), border = BorderStroke(1.dp, GuardColors.BorderBright), contentPadding = PaddingValues(horizontal = 10.dp, vertical = 2.dp)) {
                                        Text(lbl, color = GuardColors.Info, fontSize = 10.sp)
                                    }
                                }
                            }
                        }
                    }

                    // IDS + BLE + Phishing + Router + Backup (existing tools preserved!)
                    item {
                        GlassCard {
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                Text("Phishing, BLE & Router Security", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                                TextButton(onClick = onScanBle, enabled = !bleScanning) { Text(if (bleScanning) "Scanning…" else "BLE Scan", color = GuardColors.Info, fontSize = 11.sp) }
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                                OutlinedTextField(value = linkInput, onValueChange = { linkInput = it }, placeholder = { Text("Paste suspicious URL…", fontSize = 11.sp) }, singleLine = true, modifier = Modifier.weight(1f), shape = RoundedCornerShape(10.dp), colors = OutlinedTextFieldDefaults.colors(focusedBorderColor = GuardColors.Info, unfocusedBorderColor = GuardColors.Border, focusedTextColor = GuardColors.TextPrimary, unfocusedTextColor = GuardColors.TextPrimary))
                                Button(onClick = { if (linkInput.isNotBlank()) onScanPhishing(linkInput) }, shape = RoundedCornerShape(10.dp), colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Info, contentColor = GuardColors.Background)) { Text("Scan", fontSize = 11.sp, fontWeight = FontWeight.Bold) }
                            }
                            phishingReport?.let { rep ->
                                Spacer(Modifier.height(4.dp))
                                RiskBadge("${rep.level.name} ${rep.riskScore}/100", rep.level)
                                Text(rep.verdict, color = GuardColors.TextSecondary, fontSize = 10.sp)
                            }
                            if (!bleMessage.isNullOrBlank()) Text(bleMessage, color = GuardColors.Warning, fontSize = 10.sp)
                            bleTrackers.take(4).forEach { t ->
                                Text("${t.vendorHint} (${t.address.takeLast(8)}) · ${t.rssi} dBm", color = if (t.isSuspicious) GuardColors.Critical else GuardColors.TextSecondary, fontSize = 10.sp)
                            }
                            Spacer(Modifier.height(6.dp))
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                                OutlinedTextField(value = wolMac, onValueChange = { wolMac = it }, placeholder = { Text("MAC AA:BB:CC:DD:EE:FF", fontSize = 11.sp) }, singleLine = true, modifier = Modifier.weight(1f), shape = RoundedCornerShape(10.dp), colors = OutlinedTextFieldDefaults.colors(focusedBorderColor = GuardColors.Safe, unfocusedBorderColor = GuardColors.Border, focusedTextColor = GuardColors.TextPrimary, unfocusedTextColor = GuardColors.TextPrimary))
                                Button(onClick = { onSendWol(wolMac) }, shape = RoundedCornerShape(10.dp), colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Safe, contentColor = GuardColors.Background)) { Text("WoL", fontSize = 11.sp, fontWeight = FontWeight.Bold) }
                            }
                            if (!wolMessage.isNullOrBlank()) Text(wolMessage, color = GuardColors.Info, fontSize = 10.sp)
                            OutlinedButton(onClick = onCheckRouter, modifier = Modifier.fillMaxWidth().padding(top = 6.dp), shape = RoundedCornerShape(9.dp), border = BorderStroke(1.dp, GuardColors.BorderBright)) {
                                Text("Run Router Security Check", color = GuardColors.TextPrimary, fontSize = 11.sp)
                            }
                            routerReport?.let { Text("${it.gatewayIp}: ${it.summary}", color = riskColor(it.level), fontSize = 10.sp) }
                        }
                    }

                    item {
                        GlassCard {
                            Text("WireGuard Blueprint & Encrypted Backup", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                            Spacer(Modifier.height(6.dp))
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                                OutlinedTextField(value = wgEndpoint, onValueChange = { wgEndpoint = it }, placeholder = { Text("home.dyndns.org:51820", fontSize = 11.sp) }, singleLine = true, modifier = Modifier.weight(1f), shape = RoundedCornerShape(10.dp), colors = OutlinedTextFieldDefaults.colors(focusedBorderColor = GuardColors.Info, unfocusedBorderColor = GuardColors.Border, focusedTextColor = GuardColors.TextPrimary, unfocusedTextColor = GuardColors.TextPrimary))
                                OutlinedButton(onClick = { onShareWireGuardTemplate(WireGuardBlueprint.generateClientConfig(wgEndpoint) + "\n\n" + WireGuardBlueprint.generateServerChecklist()) }, shape = RoundedCornerShape(9.dp)) { Text("Export", fontSize = 11.sp) }
                            }
                            Spacer(Modifier.height(6.dp))
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                OutlinedButton(onClick = { showEncryptDialog = true }, modifier = Modifier.weight(1f), shape = RoundedCornerShape(9.dp), border = BorderStroke(1.dp, GuardColors.Safe)) { Text("Encrypt Export", color = GuardColors.Safe, fontSize = 11.sp) }
                                OutlinedButton(onClick = { showDecryptDialog = true }, modifier = Modifier.weight(1f), shape = RoundedCornerShape(9.dp), border = BorderStroke(1.dp, GuardColors.Info)) { Text("Decrypt Restore", color = GuardColors.Info, fontSize = 11.sp) }
                            }
                            if (!backupMsg.isNullOrBlank()) Text(backupMsg!!, color = GuardColors.Info, fontSize = 10.sp)
                            if (idsAnomalies.isNotEmpty()) {
                                Spacer(Modifier.height(6.dp))
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                    Text("IDS Anomalies (${idsAnomalies.size})", color = GuardColors.Warning, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                                    TextButton(onClick = onClearIds) { Text("Clear", fontSize = 10.sp) }
                                }
                                idsAnomalies.take(3).forEach { Text("• ${it.title}: ${it.target}", color = GuardColors.TextSecondary, fontSize = 10.sp) }
                            }
                            Spacer(Modifier.height(6.dp))
                            Button(onClick = onExportHtmlReport, modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(9.dp), colors = ButtonDefaults.buttonColors(containerColor = GuardColors.SurfaceElevated, contentColor = GuardColors.TextPrimary)) {
                                Text("Export Shareable HTML Audit Report", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                            }
                        }
                    }
                }

                // ==================== TAB 1: SECURE FILE SHREDDER & CLEANER ====================
                1 -> {
                    item {
                        GlassCard(borderColor = GuardColors.Critical.copy(alpha = 0.5f)) {
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Icon(Icons.Rounded.DeleteForever, contentDescription = null, tint = GuardColors.Critical)
                                Text("Secure File Shredder", color = GuardColors.TextPrimary, fontSize = 14.sp, fontWeight = FontWeight.Bold)
                            }
                            Spacer(Modifier.height(4.dp))
                            Text(
                                "Overwrites selected files logically, obfuscates filenames, and permanently deletes them via Android SAF (no broad storage permission). Hardware note: on UFS 4.0 flash with FBE & wear-leveling, retired spare NAND cells are managed by the controller.",
                                color = GuardColors.TextMuted,
                                fontSize = 10.sp
                            )
                            Spacer(Modifier.height(8.dp))
                            Text("Overwrite Standard", color = GuardColors.TextSecondary, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                            Spacer(Modifier.height(4.dp))
                            Row(modifier = Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                ShredMode.entries.forEach { mode ->
                                    FilterChip(
                                        selected = config.shredMode == mode,
                                        onClick = { onSetShredMode(mode) },
                                        label = { Text(mode.label, fontSize = 11.sp) },
                                        colors = FilterChipDefaults.filterChipColors(
                                            selectedContainerColor = GuardColors.CriticalBg,
                                            selectedLabelColor = GuardColors.Critical
                                        )
                                    )
                                }
                            }
                            Text(config.shredMode.description, color = GuardColors.TextMuted, fontSize = 10.sp)
                            Spacer(Modifier.height(10.dp))
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Button(
                                    onClick = onPickFilesToShred,
                                    enabled = !shredding,
                                    modifier = Modifier.weight(1f),
                                    shape = RoundedCornerShape(10.dp),
                                    colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Critical, contentColor = GuardColors.TextPrimary)
                                ) {
                                    if (shredding) CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp, color = GuardColors.TextPrimary)
                                    else Text("Pick Files to Shred", fontSize = 11.sp, fontWeight = FontWeight.Bold)
                                }
                                OutlinedButton(
                                    onClick = { showCacheWipeDialog = true },
                                    enabled = !shredding,
                                    shape = RoundedCornerShape(10.dp),
                                    border = BorderStroke(1.dp, GuardColors.Warning)
                                ) {
                                    Text("Wipe App Data", color = GuardColors.Warning, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                                }
                            }
                            if (!shredMessage.isNullOrBlank()) {
                                Spacer(Modifier.height(6.dp))
                                Text(shredMessage, color = GuardColors.Safe, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                            }
                        }
                    }

                    // Folder Junk, APK & Duplicate Scanner
                    item {
                        GlassCard(borderColor = GuardColors.Info.copy(alpha = 0.45f)) {
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text("Folder Junk & Duplicate Finder", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                                    Text("Finds leftover APKs, temp files, 0-byte, >10 MB & SHA-256 duplicates", color = GuardColors.TextMuted, fontSize = 10.sp)
                                }
                                OutlinedButton(
                                    onClick = onPickFolderForJunk,
                                    enabled = !junkScanning,
                                    shape = RoundedCornerShape(9.dp),
                                    border = BorderStroke(1.dp, GuardColors.Info)
                                ) {
                                    if (junkScanning) CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp, color = GuardColors.Info)
                                    else {
                                        Icon(Icons.Rounded.FolderOpen, contentDescription = null, tint = GuardColors.Info, modifier = Modifier.size(15.dp))
                                        Spacer(Modifier.width(4.dp))
                                        Text("Scan Folder", color = GuardColors.Info, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                                    }
                                }
                            }
                            junkReport?.let { rep ->
                                Spacer(Modifier.height(8.dp))
                                if (!rep.error.isNullOrBlank()) {
                                    Text(rep.error, color = GuardColors.Warning, fontSize = 11.sp)
                                } else {
                                    KeyValueRow("Folder", "${rep.folderLabel} (${rep.filesScanned} files scanned)")
                                    KeyValueRow("Reclaimable", SecureFileShredder.formatBytes(rep.totalReclaimableBytes))
                                    if (rep.candidates.isEmpty()) {
                                        Text("No leftover junk, APKs, or duplicates found.", color = GuardColors.Safe, fontSize = 11.sp)
                                    } else {
                                        val junkUris = rep.candidates.filter { it.category == "Temp / Cache" || it.category == "Empty" || it.category == "Duplicate" }.map { Uri.parse(it.uriString) }
                                        if (junkUris.isNotEmpty()) {
                                            Spacer(Modifier.height(6.dp))
                                            Button(
                                                onClick = { onQueueShredUris(junkUris) },
                                                modifier = Modifier.fillMaxWidth(),
                                                shape = RoundedCornerShape(9.dp),
                                                colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Critical, contentColor = GuardColors.TextPrimary)
                                            ) { Text("Shred All Safe Junk & Duplicates (${junkUris.size})", fontSize = 11.sp, fontWeight = FontWeight.Bold) }
                                        }
                                        rep.candidates.take(20).forEach { cand ->
                                            Spacer(Modifier.height(4.dp))
                                            HorizontalDivider(color = GuardColors.Border)
                                            Row(modifier = Modifier.fillMaxWidth().padding(top = 4.dp), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                                Column(modifier = Modifier.weight(1f)) {
                                                    Text(cand.name, color = GuardColors.TextPrimary, fontSize = 11.sp, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                                    Text("${cand.category} · ${SecureFileShredder.formatBytes(cand.sizeBytes)} · ${cand.reason}", color = GuardColors.TextMuted, fontSize = 9.sp)
                                                }
                                                TextButton(onClick = { onQueueShredUris(listOf(Uri.parse(cand.uriString))) }) {
                                                    Text("Shred", color = GuardColors.Critical, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if (shredResults.isNotEmpty()) {
                        item {
                            GlassCard {
                                Text("Recent Shred Log", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                                shredResults.take(12).forEach { res ->
                                    Row(modifier = Modifier.fillMaxWidth().padding(vertical = 2.dp), horizontalArrangement = Arrangement.SpaceBetween) {
                                        Text(res.name, color = GuardColors.TextPrimary, fontSize = 11.sp, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                                        RiskBadge(
                                            if (res.deleted) "${res.passesCompleted}p DONE" else "FAILED",
                                            if (res.deleted) RiskLevel.SAFE else RiskLevel.CRITICAL
                                        )
                                    }
                                    if (!res.error.isNullOrBlank()) Text(res.error, color = GuardColors.Warning, fontSize = 9.sp)
                                }
                            }
                        }
                    }
                }

                // ==================== TAB 2: PHONE USAGE OPTIMIZER ====================
                2 -> {
                    item {
                        GlassCard(borderColor = GuardColors.Safe.copy(alpha = 0.5f)) {
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Icon(Icons.Rounded.Speed, contentDescription = null, tint = GuardColors.Safe)
                                    Text("Device Health & Optimizer", color = GuardColors.TextPrimary, fontSize = 14.sp, fontWeight = FontWeight.Bold)
                                }
                                RiskBadge("${deviceTelemetry.healthScore}/100", if (deviceTelemetry.healthScore >= 80) RiskLevel.SAFE else if (deviceTelemetry.healthScore >= 55) RiskLevel.WARNING else RiskLevel.CRITICAL)
                            }
                            Spacer(Modifier.height(6.dp))
                            val ramUsedPct = if (deviceTelemetry.ramTotalBytes > 0L) (1f - deviceTelemetry.ramAvailableBytes.toFloat() / deviceTelemetry.ramTotalBytes.toFloat()).coerceIn(0f, 1f) else 0f
                            val stoUsedPct = if (deviceTelemetry.storageTotalBytes > 0L) (1f - deviceTelemetry.storageFreeBytes.toFloat() / deviceTelemetry.storageTotalBytes.toFloat()).coerceIn(0f, 1f) else 0f

                            KeyValueRow("RAM Available", "${SecureFileShredder.formatBytes(deviceTelemetry.ramAvailableBytes)} / ${SecureFileShredder.formatBytes(deviceTelemetry.ramTotalBytes)}")
                            LinearProgressIndicator(progress = { ramUsedPct }, modifier = Modifier.fillMaxWidth().height(6.dp).clip(RoundedCornerShape(3.dp)), color = if (deviceTelemetry.lowMemory) GuardColors.Critical else GuardColors.Info, trackColor = GuardColors.SurfaceElevated)
                            Spacer(Modifier.height(6.dp))
                            KeyValueRow("Storage Free", "${SecureFileShredder.formatBytes(deviceTelemetry.storageFreeBytes)} / ${SecureFileShredder.formatBytes(deviceTelemetry.storageTotalBytes)}")
                            LinearProgressIndicator(progress = { stoUsedPct }, modifier = Modifier.fillMaxWidth().height(6.dp).clip(RoundedCornerShape(3.dp)), color = if (stoUsedPct > 0.90f) GuardColors.Warning else GuardColors.Safe, trackColor = GuardColors.SurfaceElevated)
                            Spacer(Modifier.height(6.dp))
                            KeyValueRow("Battery & Thermal", "${if (deviceTelemetry.batteryLevelPct >= 0) "${deviceTelemetry.batteryLevelPct}%" else "—"} · ${"%.1f".format(deviceTelemetry.batteryTempC)}°C · ${deviceTelemetry.thermalStatusLabel}${if (deviceTelemetry.isCharging) " (Charging)" else ""}")
                            KeyValueRow("OneGuard Temp Cache", SecureFileShredder.formatBytes(deviceTelemetry.oneGuardCacheBytes))
                            Spacer(Modifier.height(8.dp))
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Button(
                                    onClick = onRunDeepOptimize,
                                    enabled = !optimizing,
                                    modifier = Modifier.weight(1f),
                                    shape = RoundedCornerShape(10.dp),
                                    colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Safe, contentColor = GuardColors.Background)
                                ) {
                                    if (optimizing) CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp, color = GuardColors.Background)
                                    else Text("Optimize & Retrain", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                                }
                                OutlinedButton(onClick = onRefreshTelemetry, shape = RoundedCornerShape(10.dp)) {
                                    Text("Refresh", fontSize = 11.sp)
                                }
                            }
                            if (!optimizeMessage.isNullOrBlank()) {
                                Spacer(Modifier.height(6.dp))
                                Text(optimizeMessage, color = GuardColors.Safe, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                            }
                        }
                    }

                    // Adaptive Resource Profiles
                    item {
                        SectionHeader(title = "OneGuard Performance Profiles")
                        Spacer(Modifier.height(4.dp))
                        OptimizerProfile.entries.forEach { profile ->
                            val selected = config.optimizerProfile == profile
                            GlassCard(
                                borderColor = if (selected) GuardColors.Safe else GuardColors.Border,
                                containerColor = if (selected) GuardColors.SafeBg.copy(alpha = 0.45f) else GuardColors.Surface,
                                onClick = { onApplyOptimizerProfile(profile) }
                            ) {
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(profile.label, color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                                        Text(profile.shortDesc, color = GuardColors.TextSecondary, fontSize = 10.sp)
                                    }
                                    if (selected) Icon(Icons.Rounded.CheckCircle, contentDescription = null, tint = GuardColors.Safe)
                                }
                            }
                            Spacer(Modifier.height(6.dp))
                        }
                    }

                    // ColorOS Real Optimization Shortcuts
                    item {
                        GlassCard {
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Icon(Icons.Rounded.Memory, contentDescription = null, tint = GuardColors.Info)
                                Text("ColorOS System Tuning Shortcuts", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                            }
                            Text("Opens official Android/ColorOS controls — no fake RAM-killing loops.", color = GuardColors.TextMuted, fontSize = 10.sp)
                            Spacer(Modifier.height(6.dp))
                            val shortcuts = listOf(
                                "Storage Cleanup" to Settings.ACTION_INTERNAL_STORAGE_SETTINGS,
                                "Battery & Background Power" to Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS,
                                "Manage Installed Apps" to Settings.ACTION_APPLICATION_SETTINGS,
                                "Device Security & Updates" to Settings.ACTION_SECURITY_SETTINGS
                            )
                            shortcuts.forEach { (label, action) ->
                                OutlinedButton(
                                    onClick = { onOpenSettingsAction(action) },
                                    modifier = Modifier.fillMaxWidth().padding(vertical = 2.dp),
                                    shape = RoundedCornerShape(9.dp),
                                    border = BorderStroke(1.dp, GuardColors.BorderBright)
                                ) { Text(label, color = GuardColors.TextPrimary, fontSize = 11.sp) }
                            }
                        }
                    }

                    // Heavy Background Data Usage Auditor
                    item {
                        GlassCard {
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                Text("Heavy Network Usage (7d)", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                                if (!hasUsageAccess) TextButton(onClick = onOpenUsageAccess) { Text("Grant Access", color = GuardColors.Warning, fontSize = 11.sp) }
                                else TextButton(onClick = { onLoadUsage(7) }) { Text("Load", color = GuardColors.Info, fontSize = 11.sp) }
                            }
                            appUsage.take(6).forEach { u ->
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(u.appName, color = GuardColors.TextPrimary, fontSize = 11.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                        Text(SecureFileShredder.formatBytes(u.totalBytes), color = GuardColors.TextMuted, fontSize = 9.sp)
                                    }
                                    TextButton(onClick = { onBlockApp(u.packageName) }) { Text("Block", color = GuardColors.Critical, fontSize = 10.sp) }
                                }
                            }
                        }
                    }
                }

                // ==================== TAB 3: ADAPTIVE AI THREAT TRAINER ====================
                3 -> {
                    item {
                        GlassCard(borderColor = GuardColors.Info.copy(alpha = 0.55f)) {
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Icon(Icons.Rounded.Psychology, contentDescription = null, tint = GuardColors.Info)
                                Text("Adaptive Threat Trainer (On-Device)", color = GuardColors.TextPrimary, fontSize = 14.sp, fontWeight = FontWeight.Bold)
                            }
                            Text(
                                "Online feature-weight learning engine running 100% locally. Trains continuously from your Safe/Threat feedback, block/allow rules, and hourly query velocity baseline.",
                                color = GuardColors.TextMuted,
                                fontSize = 10.sp
                            )
                            Spacer(Modifier.height(8.dp))
                            KeyValueRow("Samples Trained", "${adaptiveStats.threatSamples} threats · ${adaptiveStats.safeSamples} safe")
                            KeyValueRow("Learned Tokens", "${adaptiveStats.learnedTokensCount} domain features")
                            KeyValueRow("Baseline Observed", "${adaptiveStats.baselineHoursObserved} hour(s) (avg ${"%.0f".format(adaptiveStats.avgHourlyQueries)} q/hr)")
                            KeyValueRow("Last Trained", if (adaptiveStats.lastTrainedAtMs > 0L) NetUtils.formatDateTime(adaptiveStats.lastTrainedAtMs) else "Seeded baseline")
                            Spacer(Modifier.height(6.dp))
                            SuiteToggle("Continuous Auto-Training", "Updates weights automatically during optimize & scans", config.autoTrainEnabled, onToggleAutoTrain)
                            Spacer(Modifier.height(6.dp))
                            Text("Adaptive Sensitivity", color = GuardColors.TextSecondary, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                            Row(modifier = Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                AdaptiveSensitivity.entries.forEach { s ->
                                    FilterChip(
                                        selected = config.adaptiveSensitivity == s,
                                        onClick = { onSetAdaptiveSensitivity(s) },
                                        label = { Text(s.label, fontSize = 11.sp) },
                                        colors = FilterChipDefaults.filterChipColors(selectedContainerColor = GuardColors.InfoBg, selectedLabelColor = GuardColors.Info)
                                    )
                                }
                            }
                            Spacer(Modifier.height(8.dp))
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Button(
                                    onClick = onTrainModelNow,
                                    enabled = !trainingRunning,
                                    modifier = Modifier.weight(1f),
                                    shape = RoundedCornerShape(10.dp),
                                    colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Info, contentColor = GuardColors.Background)
                                ) {
                                    if (trainingRunning) CircularProgressIndicator(modifier = Modifier.size(14.dp), strokeWidth = 2.dp, color = GuardColors.Background)
                                    else Text("Train Now", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                                }
                                OutlinedButton(onClick = onExportAdaptiveModel, shape = RoundedCornerShape(10.dp)) { Text("Export", fontSize = 11.sp) }
                                OutlinedButton(onClick = { showResetModelDialog = true }, shape = RoundedCornerShape(10.dp), border = BorderStroke(1.dp, GuardColors.Critical)) { Text("Reset", color = GuardColors.Critical, fontSize = 11.sp) }
                            }
                        }
                    }

                    // Interactive Sandbox & Feedback Loop
                    item {
                        GlassCard {
                            Text("Test & Train Domain Sandbox", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                            Text("Inspect risk feature breakdown, then label Safe or Threat to teach the model & update firewall rules.", color = GuardColors.TextMuted, fontSize = 10.sp)
                            Spacer(Modifier.height(6.dp))
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                                OutlinedTextField(
                                    value = trainInput,
                                    onValueChange = { trainInput = it },
                                    placeholder = { Text("e.g. sbi-kyc-update.xyz", fontSize = 11.sp) },
                                    singleLine = true,
                                    modifier = Modifier.weight(1f),
                                    shape = RoundedCornerShape(10.dp),
                                    colors = OutlinedTextFieldDefaults.colors(focusedBorderColor = GuardColors.Info, unfocusedBorderColor = GuardColors.Border, focusedTextColor = GuardColors.TextPrimary, unfocusedTextColor = GuardColors.TextPrimary)
                                )
                                Button(onClick = { if (trainInput.isNotBlank()) onEvaluateDomainAdaptive(trainInput) }, shape = RoundedCornerShape(10.dp), colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Info, contentColor = GuardColors.Background)) {
                                    Text("Score", fontSize = 11.sp, fontWeight = FontWeight.Bold)
                                }
                            }
                            adaptiveEval?.let { ev ->
                                Spacer(Modifier.height(8.dp))
                                HorizontalDivider(color = GuardColors.Border)
                                Spacer(Modifier.height(6.dp))
                                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                                    Text(ev.domain, color = GuardColors.TextPrimary, fontSize = 12.sp, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
                                    RiskBadge("${ev.level.name} ${ev.score}/100", ev.level)
                                }
                                Text("Shannon entropy: ${"%.2f".format(ev.entropy)}", color = GuardColors.TextMuted, fontSize = 10.sp)
                                ev.breakdown.forEach { Text("• $it", color = GuardColors.TextSecondary, fontSize = 10.sp) }
                                Spacer(Modifier.height(8.dp))
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Button(onClick = { onTrainDomainFeedback(ev.domain, false) }, modifier = Modifier.weight(1f), shape = RoundedCornerShape(9.dp), colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Safe, contentColor = GuardColors.Background)) {
                                        Text("Mark Safe", fontSize = 11.sp, fontWeight = FontWeight.Bold)
                                    }
                                    Button(onClick = { onTrainDomainFeedback(ev.domain, true) }, modifier = Modifier.weight(1f), shape = RoundedCornerShape(9.dp), colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Critical, contentColor = GuardColors.TextPrimary)) {
                                        Text("Mark Threat", fontSize = 11.sp, fontWeight = FontWeight.Bold)
                                    }
                                }
                            }
                        }
                    }

                    // Top Learned Tokens
                    item {
                        GlassCard {
                            Text("Learned Feature Weights", color = GuardColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                            if (adaptiveStats.topThreatTokens.isNotEmpty()) {
                                Text("Top Risk Tokens", color = GuardColors.Critical, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                                Text(adaptiveStats.topThreatTokens.joinToString("  ·  ") { "${it.first} (+${"%.2f".format(it.second)})" }, color = GuardColors.TextSecondary, fontSize = 10.sp)
                            }
                            if (adaptiveStats.topSafeTokens.isNotEmpty()) {
                                Spacer(Modifier.height(6.dp))
                                Text("Top Trusted Tokens", color = GuardColors.Safe, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                                Text(adaptiveStats.topSafeTokens.joinToString("  ·  ") { "${it.first} (${"%.2f".format(it.second)})" }, color = GuardColors.TextSecondary, fontSize = 10.sp)
                            }
                        }
                    }
                }
            }
        }
    }

    // Explicit Permanent Shred Confirmation Dialog
    if (pendingShredUris.isNotEmpty()) {
        AlertDialog(
            onDismissRequest = onCancelPendingShred,
            containerColor = GuardColors.Surface,
            title = { Text("Permanently Shred ${pendingShredUris.size} File(s)?", color = GuardColors.Critical, fontWeight = FontWeight.Bold) },
            text = {
                Text(
                    "Mode: ${config.shredMode.label} (${config.shredMode.description}).\n\nThis cannot be undone and bypasses the recycle bin. On UFS flash storage, overwrite passes scrub logical file blocks and unlink entries.",
                    color = GuardColors.TextSecondary,
                    fontSize = 12.sp
                )
            },
            confirmButton = {
                Button(onClick = onConfirmPendingShred, colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Critical, contentColor = GuardColors.TextPrimary)) {
                    Text("Shred Permanently", fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = { TextButton(onClick = onCancelPendingShred) { Text("Cancel") } }
        )
    }

    if (showCacheWipeDialog) {
        AlertDialog(
            onDismissRequest = { showCacheWipeDialog = false },
            containerColor = GuardColors.Surface,
            title = { Text("Deep-Wipe OneGuard Cache & Logs?", color = GuardColors.Warning, fontWeight = FontWeight.Bold) },
            text = { Text("Shreds OneGuard's temp/cache files using ${config.shredMode.label}. Choose whether to also wipe traffic logs & scan history.", color = GuardColors.TextSecondary, fontSize = 12.sp) },
            confirmButton = {
                Button(onClick = { onShredCacheAndLogs(true); showCacheWipeDialog = false }, colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Critical, contentColor = GuardColors.TextPrimary)) {
                    Text("Cache + Logs")
                }
            },
            dismissButton = {
                TextButton(onClick = { onShredCacheAndLogs(false); showCacheWipeDialog = false }) { Text("Cache Only") }
            }
        )
    }

    if (showResetModelDialog) {
        AlertDialog(
            onDismissRequest = { showResetModelDialog = false },
            containerColor = GuardColors.Surface,
            title = { Text("Reset Adaptive Model?", color = GuardColors.Critical, fontWeight = FontWeight.Bold) },
            text = { Text("Clears all locally learned feedback weights and hourly baselines, restoring seeded defaults.", color = GuardColors.TextSecondary, fontSize = 12.sp) },
            confirmButton = {
                Button(onClick = { onResetAdaptiveModel(); showResetModelDialog = false }, colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Critical, contentColor = GuardColors.TextPrimary)) { Text("Reset") }
            },
            dismissButton = { TextButton(onClick = { showResetModelDialog = false }) { Text("Cancel") } }
        )
    }

    if (showEncryptDialog) {
        var pw by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showEncryptDialog = false },
            containerColor = GuardColors.Surface,
            title = { Text("Encrypt Backup (AES-256-GCM)", color = GuardColors.TextPrimary, fontWeight = FontWeight.Bold) },
            text = { OutlinedTextField(value = pw, onValueChange = { pw = it }, label = { Text("Passphrase (min 6 chars)") }, visualTransformation = PasswordVisualTransformation(), singleLine = true) },
            confirmButton = { Button(onClick = { if (pw.length >= 6) { onExportEncryptedBackup(pw); showEncryptDialog = false } }) { Text("Export") } },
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
