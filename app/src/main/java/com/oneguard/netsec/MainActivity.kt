package com.oneguard.netsec

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Build
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.oneguard.netsec.data.VpnMode
import com.oneguard.netsec.ui.MainViewModel
import com.oneguard.netsec.ui.screens.DashboardScreen
import com.oneguard.netsec.ui.screens.DiagnosticsScreen
import com.oneguard.netsec.ui.screens.FirewallScreen
import com.oneguard.netsec.ui.screens.LanScannerScreen
import com.oneguard.netsec.ui.screens.SuiteScreen
import com.oneguard.netsec.ui.screens.WifiAuditScreen
import com.oneguard.netsec.ui.theme.GuardColors
import com.oneguard.netsec.ui.theme.OneGuardTheme
import com.oneguard.netsec.vpn.GuardVpnService

private data class NavTab(val label: String, val icon: ImageVector)

class MainActivity : FragmentActivity() {

    private val viewModel: MainViewModel by viewModels()

    override fun onResume() {
        super.onResume()
        viewModel.refreshBatteryState()
        viewModel.refreshCellular()
        viewModel.refreshLinkHealth()
    }

    @Deprecated("Deprecated in Java")
    @Suppress("DEPRECATION")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_VPN_CONSENT) {
            if (resultCode == RESULT_OK) {
                GuardVpnService.reportUiEvent(this, "UI_CONSENT_OK")
                GuardVpnService.start(this)
            } else {
                GuardVpnService.reportUiEvent(
                    this,
                    "UI_CONSENT_CANCEL code=$resultCode",
                    "VPN permission cancelled or blocked (code $resultCode). Check Settings → VPN for another active/Always-on VPN or screen overlay."
                )
            }
        } else if (requestCode == REQ_PICK_APK && resultCode == RESULT_OK) {
            data?.data?.let { uri -> viewModel.scanApkFile(uri) }
        } else if (requestCode == REQ_SHRED_FILES && resultCode == RESULT_OK && data != null) {
            val uris = mutableListOf<Uri>()
            val clip = data.clipData
            if (clip != null) {
                for (i in 0 until clip.itemCount) {
                    clip.getItemAt(i)?.uri?.let { uris += it }
                }
            } else {
                data.data?.let { uris += it }
            }
            if (uris.isNotEmpty()) viewModel.queueShredUris(uris)
        } else if (requestCode == REQ_SCAN_JUNK_FOLDER && resultCode == RESULT_OK) {
            data?.data?.let { treeUri -> viewModel.scanFolderForJunk(treeUri) }
        }
    }

    @Deprecated("Deprecated in Java")
    @Suppress("DEPRECATION")
    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        when (requestCode) {
            REQ_POST_NOTIF -> {
                val granted = grantResults.firstOrNull() == PackageManager.PERMISSION_GRANTED
                GuardVpnService.reportUiEvent(this, "UI_NOTIF_RESULT granted=$granted")
                Handler(Looper.getMainLooper()).postDelayed({
                    launchVpnConsentOrStart()
                }, 120L)
            }
            REQ_LOCATION -> {
                viewModel.runWifiAudit(triggerScan = true)
                viewModel.refreshCellular()
            }
            REQ_BLE -> {
                viewModel.scanBleTrackers()
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun launchVpnConsentOrStart() {
        try {
            val prep = VpnService.prepare(this)
            if (prep != null) {
                GuardVpnService.reportUiEvent(this, "UI_PREP_INTENT pkg=${prep.`package` ?: prep.component?.packageName}")
                startActivityForResult(prep, REQ_VPN_CONSENT)
            } else {
                GuardVpnService.reportUiEvent(this, "UI_PREP_NULL (already prepared)")
                GuardVpnService.start(this)
            }
        } catch (t: Throwable) {
            GuardVpnService.reportUiEvent(
                this,
                "UI_PREP_ERR ${t.javaClass.simpleName}: ${t.message}",
                "VPN prepare failed: ${t.javaClass.simpleName}: ${t.message}"
            )
        }
    }

    private fun startShieldWithPermissions() {
        GuardVpnService.reportUiEvent(this, "UI_TAP_ENABLE sdk=${Build.VERSION.SDK_INT}")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            try {
                GuardVpnService.reportUiEvent(this, "UI_NOTIF_PROMPT")
                ActivityCompat.requestPermissions(this, arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQ_POST_NOTIF)
            } catch (t: Throwable) {
                GuardVpnService.reportUiEvent(this, "UI_NOTIF_ERR ${t.javaClass.simpleName}")
                launchVpnConsentOrStart()
            }
        } else {
            launchVpnConsentOrStart()
        }
    }

    companion object {
        const val REQ_VPN_CONSENT = 1001
        const val REQ_POST_NOTIF = 1002
        const val REQ_LOCATION = 1003
        const val REQ_BLE = 1004
        const val REQ_PICK_APK = 1005
        const val REQ_SHRED_FILES = 1006
        const val REQ_SCAN_JUNK_FOLDER = 1007
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val tabs = listOf(
            NavTab("Shield", Icons.Rounded.Shield),
            NavTab("Wi-Fi", Icons.Rounded.Wifi),
            NavTab("LAN", Icons.Rounded.Radar),
            NavTab("Firewall", Icons.Rounded.Security),
            NavTab("Tools", Icons.Rounded.Build)
        )

        setContent {
            val config by viewModel.config.collectAsStateWithLifecycle()

            // Dynamically apply FLAG_SECURE screenshot shield
            LaunchedEffect(config.screenshotShieldEnabled) {
                if (config.screenshotShieldEnabled) {
                    window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
                } else {
                    window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                }
            }

            OneGuardTheme(mode = config.themeMode) {
                var unlocked by rememberSaveable { mutableStateOf(!config.biometricLockEnabled) }
                var showSuite by rememberSaveable { mutableStateOf(false) }
                var selectedTab by rememberSaveable { mutableIntStateOf(0) }

                fun triggerBiometric() {
                    try {
                        val mgr = BiometricManager.from(this)
                        val can = mgr.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_WEAK or BiometricManager.Authenticators.DEVICE_CREDENTIAL)
                        if (can != BiometricManager.BIOMETRIC_SUCCESS) {
                            unlocked = true
                            return
                        }
                        val prompt = BiometricPrompt(
                            this,
                            ContextCompat.getMainExecutor(this),
                            object : BiometricPrompt.AuthenticationCallback() {
                                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                                    unlocked = true
                                }
                            }
                        )
                        val info = BiometricPrompt.PromptInfo.Builder()
                            .setTitle("Unlock OneGuard")
                            .setSubtitle("Verify your fingerprint or device PIN")
                            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_WEAK or BiometricManager.Authenticators.DEVICE_CREDENTIAL)
                            .build()
                        prompt.authenticate(info)
                    } catch (_: Throwable) {
                        unlocked = true
                    }
                }

                if (!unlocked && config.biometricLockEnabled) {
                    LaunchedEffect(Unit) { triggerBiometric() }
                    Column(
                        modifier = Modifier.fillMaxSize().background(GuardColors.Background),
                        verticalArrangement = Arrangement.Center,
                        horizontalAlignment = Alignment.CenterHorizontally
                    ) {
                        Icon(Icons.Rounded.Fingerprint, contentDescription = null, tint = GuardColors.Safe, modifier = Modifier.padding(8.dp))
                        Text("OneGuard Locked", color = GuardColors.TextPrimary, fontSize = 20.sp, fontWeight = FontWeight.Bold)
                        Spacer(Modifier.height(12.dp))
                        Button(onClick = { triggerBiometric() }, shape = RoundedCornerShape(10.dp), colors = ButtonDefaults.buttonColors(containerColor = GuardColors.Safe, contentColor = GuardColors.Background)) {
                            Text("Unlock with Biometrics", fontWeight = FontWeight.Bold)
                        }
                    }
                    return@OneGuardTheme
                }

                val vpnStatus by viewModel.vpnStatus.collectAsStateWithLifecycle()
                val stats by viewModel.trafficStats.collectAsStateWithLifecycle()
                val logs by viewModel.trafficLogs.collectAsStateWithLifecycle()
                val scanHistory by viewModel.scanHistory.collectAsStateWithLifecycle()
                val idsAnomalies by viewModel.idsAnomalies.collectAsStateWithLifecycle()
                val linkHealth by viewModel.linkHealth.collectAsStateWithLifecycle()
                val speedMeterRunning by viewModel.speedMeterRunning.collectAsStateWithLifecycle()
                val lastCrash by viewModel.lastCrash.collectAsStateWithLifecycle()
                val wifiReport by viewModel.wifiReport.collectAsStateWithLifecycle()
                val wifiScanning by viewModel.wifiScanning.collectAsStateWithLifecycle()
                val cellular by viewModel.cellularSnapshot.collectAsStateWithLifecycle()
                val lanDevices by viewModel.lanDevices.collectAsStateWithLifecycle()
                val lanScanning by viewModel.lanScanning.collectAsStateWithLifecycle()
                val lanProgress by viewModel.lanProgress.collectAsStateWithLifecycle()
                val lanSubnet by viewModel.lanSubnetLabel.collectAsStateWithLifecycle()
                val portScanningIp by viewModel.portScanningIp.collectAsStateWithLifecycle()
                val customPortResult by viewModel.customPortResult.collectAsStateWithLifecycle()
                val installedApps by viewModel.installedApps.collectAsStateWithLifecycle()
                val appsLoading by viewModel.appsLoading.collectAsStateWithLifecycle()
                val updatingBlocklist by viewModel.updatingBlocklist.collectAsStateWithLifecycle()
                val blocklistMsg by viewModel.blocklistMessage.collectAsStateWithLifecycle()
                val tlsReport by viewModel.tlsReport.collectAsStateWithLifecycle()
                val tlsLoading by viewModel.tlsLoading.collectAsStateWithLifecycle()
                val pingReport by viewModel.pingReport.collectAsStateWithLifecycle()
                val pingRunning by viewModel.pingRunning.collectAsStateWithLifecycle()
                val tracerouteReport by viewModel.tracerouteReport.collectAsStateWithLifecycle()
                val tracerouteRunning by viewModel.tracerouteRunning.collectAsStateWithLifecycle()
                val dnsReport by viewModel.dnsCompareReport.collectAsStateWithLifecycle()
                val dnsLoading by viewModel.dnsCompareLoading.collectAsStateWithLifecycle()
                val multiSpeedReport by viewModel.multiSpeedReport.collectAsStateWithLifecycle()
                val downloadReport by viewModel.downloadReport.collectAsStateWithLifecycle()
                val proxyReport by viewModel.proxyTestReport.collectAsStateWithLifecycle()
                val proxyTesting by viewModel.proxyTesting.collectAsStateWithLifecycle()
                val ipReport by viewModel.publicIpReport.collectAsStateWithLifecycle()
                val headerReport by viewModel.headerReport.collectAsStateWithLifecycle()
                val whoisReport by viewModel.whoisReport.collectAsStateWithLifecycle()
                val ipHeaderLoading by viewModel.ipHeaderLoading.collectAsStateWithLifecycle()
                val selfTestReport by viewModel.selfTestReport.collectAsStateWithLifecycle()
                val selfTestLoading by viewModel.selfTestLoading.collectAsStateWithLifecycle()
                val appUsage by viewModel.appUsage.collectAsStateWithLifecycle()
                val hasUsageAccess by viewModel.hasUsageAccess.collectAsStateWithLifecycle()
                val bleTrackers by viewModel.bleTrackers.collectAsStateWithLifecycle()
                val bleScanning by viewModel.bleScanning.collectAsStateWithLifecycle()
                val bleMessage by viewModel.bleMessage.collectAsStateWithLifecycle()
                val phishingReport by viewModel.phishingReport.collectAsStateWithLifecycle()
                val routerReport by viewModel.routerReport.collectAsStateWithLifecycle()
                val wolMessage by viewModel.wolMessage.collectAsStateWithLifecycle()
                val fullScanSummary by viewModel.fullScanSummary.collectAsStateWithLifecycle()
                val fullScanning by viewModel.fullScanning.collectAsStateWithLifecycle()
                val postureReport by viewModel.postureReport.collectAsStateWithLifecycle()
                val postureScanning by viewModel.postureScanning.collectAsStateWithLifecycle()
                val appThreats by viewModel.appThreats.collectAsStateWithLifecycle()
                val appThreatScanning by viewModel.appThreatScanning.collectAsStateWithLifecycle()
                val apkScanReport by viewModel.apkScanReport.collectAsStateWithLifecycle()
                val apkScanning by viewModel.apkScanning.collectAsStateWithLifecycle()
                val deviceTelemetry by viewModel.deviceTelemetry.collectAsStateWithLifecycle()
                val optimizeMessage by viewModel.optimizeMessage.collectAsStateWithLifecycle()
                val optimizing by viewModel.optimizing.collectAsStateWithLifecycle()
                val shredResults by viewModel.shredResults.collectAsStateWithLifecycle()
                val pendingShredUris by viewModel.pendingShredUris.collectAsStateWithLifecycle()
                val shredding by viewModel.shredding.collectAsStateWithLifecycle()
                val shredMessage by viewModel.shredMessage.collectAsStateWithLifecycle()
                val junkReport by viewModel.junkReport.collectAsStateWithLifecycle()
                val junkScanning by viewModel.junkScanning.collectAsStateWithLifecycle()
                val adaptiveStats by viewModel.adaptiveStats.collectAsStateWithLifecycle()
                val adaptiveEval by viewModel.adaptiveEval.collectAsStateWithLifecycle()
                val trainingRunning by viewModel.trainingRunning.collectAsStateWithLifecycle()

                fun switchModeAndStart(mode: VpnMode) {
                    viewModel.setVpnMode(mode)
                    if (!vpnStatus.running) startShieldWithPermissions()
                }

                // Default ON when app starts (runs once per launch so manual Stop Shield is respected)
                var autoStartAttempted by rememberSaveable { mutableStateOf(false) }
                LaunchedEffect(Unit) {
                    if (com.oneguard.netsec.vpn.ShieldAutoStartPolicy.shouldAutoStartOnOpen(
                            alreadyAttempted = autoStartAttempted,
                            autoStartEnabled = config.autoStartOnAppOpen,
                            shieldRunning = vpnStatus.running
                        )
                    ) {
                        autoStartAttempted = true
                        kotlinx.coroutines.delay(350L)
                        if (!GuardVpnService.status.value.running) {
                            GuardVpnService.reportUiEvent(this@MainActivity, "UI_AUTO_START")
                            startShieldWithPermissions()
                        }
                    }
                }

                if (showSuite) {
                    SuiteScreen(
                        config = config,
                        linkHealth = linkHealth,
                        privacyScorecard = viewModel.computePrivacyScorecard(),
                        idsAnomalies = idsAnomalies,
                        selfTestReport = selfTestReport,
                        selfTestLoading = selfTestLoading,
                        fullScanSummary = fullScanSummary,
                        fullScanning = fullScanning,
                        postureReport = postureReport,
                        postureScanning = postureScanning,
                        appThreats = appThreats,
                        appThreatScanning = appThreatScanning,
                        apkScanReport = apkScanReport,
                        apkScanning = apkScanning,
                        deviceTelemetry = deviceTelemetry,
                        optimizeMessage = optimizeMessage,
                        optimizing = optimizing,
                        shredResults = shredResults,
                        pendingShredUris = pendingShredUris,
                        shredding = shredding,
                        shredMessage = shredMessage,
                        junkReport = junkReport,
                        junkScanning = junkScanning,
                        adaptiveStats = adaptiveStats,
                        adaptiveEval = adaptiveEval,
                        trainingRunning = trainingRunning,
                        appUsage = appUsage,
                        hasUsageAccess = hasUsageAccess,
                        bleTrackers = bleTrackers,
                        bleScanning = bleScanning,
                        bleMessage = bleMessage,
                        phishingReport = phishingReport,
                        routerReport = routerReport,
                        wolMessage = wolMessage,
                        speedMeterRunning = speedMeterRunning,
                        onBack = { showSuite = false },
                        onRunSelfTest = { viewModel.runSelfTest() },
                        onRunFullSecurityScan = { viewModel.runFullSecurityScan() },
                        onRunPostureAudit = { viewModel.runDevicePostureAudit(notifyOnCritical = true) },
                        onScanAppThreats = { includeSys -> viewModel.scanInstalledAppThreats(includeSys) },
                        onPickApkToScan = { launchApkPicker() },
                        onOpenSettingsAction = { action -> openSettingsSafe(action) },
                        onOpenAppInfo = { pkg -> openAppDetailsFor(pkg) },
                        onToggleRealtimeAppScan = { viewModel.setRealtimeAppScan(it) },
                        onTogglePostureAlerts = { viewModel.setPostureAlerts(it) },
                        onSetShredMode = { viewModel.setShredMode(it) },
                        onPickFilesToShred = { launchShredFilesPicker() },
                        onPickFolderForJunk = { launchJunkFolderPicker() },
                        onQueueShredUris = { uris -> viewModel.queueShredUris(uris) },
                        onConfirmPendingShred = { viewModel.confirmPendingShred() },
                        onCancelPendingShred = { viewModel.cancelPendingShred() },
                        onShredCacheAndLogs = { clearLogs -> viewModel.shredOneGuardCacheAndLogs(clearLogs) },
                        onApplyOptimizerProfile = { viewModel.applyOptimizerProfile(it) },
                        onRefreshTelemetry = { viewModel.refreshDeviceTelemetry() },
                        onRunDeepOptimize = { viewModel.runDeepOptimize() },
                        onSetAdaptiveSensitivity = { viewModel.setAdaptiveSensitivity(it) },
                        onToggleAutoTrain = { viewModel.setAutoTrainEnabled(it) },
                        onTrainModelNow = { viewModel.trainAdaptiveModelNow() },
                        onEvaluateDomainAdaptive = { viewModel.evaluateDomainAdaptive(it) },
                        onTrainDomainFeedback = { dom, threat -> viewModel.trainDomainFeedback(dom, threat) },
                        onExportAdaptiveModel = { shareText(viewModel.exportAdaptiveModelJson(), "application/json", "OneGuard Adaptive Model") },
                        onResetAdaptiveModel = { viewModel.resetAdaptiveModel() },
                        onSelectProfile = { viewModel.selectNetworkProfile(it) },
                        onActivateLockdown = {
                            viewModel.activateLockdownPreset()
                            switchModeAndStart(VpnMode.DNS_SHIELD)
                        },
                        onSnoozeMinutes = { viewModel.snoozeAdBlockMinutes(it) },
                        onToggleHedgedDoh = { viewModel.setHedgedDoh(it) },
                        onToggleDotFallback = { viewModel.setDotFallback(it) },
                        onToggleCaptiveAutoPause = { viewModel.setCaptiveAutoPause(it) },
                        onToggleAutoOpen = { viewModel.setAutoStartOnAppOpen(it) },
                        onToggleAutoBoot = { viewModel.setAutoStartOnBoot(it) },
                        onToggleDualLinkDl = { viewModel.setDualLinkDownload(it) },
                        onToggleBiometric = { viewModel.setBiometricLock(it) },
                        onToggleScreenshotShield = { viewModel.setScreenshotShield(it) },
                        onToggleSpeedMeter = { viewModel.toggleSpeedMeter(it) },
                        onOpenVpnSettings = { openSettingsSafe(Settings.ACTION_VPN_SETTINGS) },
                        onOpenUsageAccess = { openSettingsSafe(Settings.ACTION_USAGE_ACCESS_SETTINGS) },
                        onLoadUsage = { viewModel.loadAppUsage(it) },
                        onBlockApp = { pkg -> viewModel.toggleAppBlocked(pkg, true) },
                        onScanBle = {
                            val perms = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                                arrayOf(Manifest.permission.BLUETOOTH_SCAN)
                            } else {
                                arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)
                            }
                            ActivityCompat.requestPermissions(this@MainActivity, perms, REQ_BLE)
                        },
                        onScanPhishing = { viewModel.scanPhishing(it) },
                        onSendWol = { viewModel.sendWol(it) },
                        onCheckRouter = { viewModel.checkRouter() },
                        onClearIds = { viewModel.clearIdsAnomalies() },
                        onExportHtmlReport = { shareText(viewModel.exportHtmlAuditReport(), "text/html", "OneGuard Security Audit Report") },
                        onExportEncryptedBackup = { pw -> shareText(viewModel.exportEncryptedBackup(pw), "text/plain", "OneGuard Encrypted Backup") },
                        onImportEncryptedBackup = { blob, pw -> viewModel.importEncryptedBackup(blob, pw) },
                        onShareWireGuardTemplate = { shareText(it, "text/plain", "WireGuard Bonding Template") }
                    )
                    return@OneGuardTheme
                }

                Scaffold(
                    containerColor = GuardColors.Background,
                    bottomBar = {
                        NavigationBar(containerColor = GuardColors.NavBar) {
                            tabs.forEachIndexed { idx, tab ->
                                NavigationBarItem(
                                    selected = selectedTab == idx,
                                    onClick = { selectedTab = idx },
                                    icon = { Icon(tab.icon, contentDescription = tab.label) },
                                    label = { Text(tab.label, fontSize = 10.sp) },
                                    colors = NavigationBarItemDefaults.colors(
                                        selectedIconColor = GuardColors.Safe,
                                        selectedTextColor = GuardColors.Safe,
                                        unselectedIconColor = GuardColors.TextMuted,
                                        unselectedTextColor = GuardColors.TextMuted,
                                        indicatorColor = GuardColors.SafeBg
                                    )
                                )
                            }
                        }
                    }
                ) { innerPadding ->
                    Box(modifier = Modifier.fillMaxSize().padding(innerPadding)) {
                        when (selectedTab) {
                            0 -> DashboardScreen(
                                securityScore = viewModel.computeOverallSecurityScore(),
                                vpnStatus = vpnStatus,
                                config = config,
                                stats = stats,
                                wifiReport = wifiReport,
                                cellular = cellular,
                                lanDevices = lanDevices,
                                lastCrash = lastCrash,
                                onShareCrash = { shareText(it, "text/plain", "OneGuard Crash Report") },
                                onDismissCrash = { viewModel.dismissLastCrash() },
                                onShareDiagnostics = { shareText(viewModel.getDiagnosticReport(), "text/plain", "OneGuard Diagnostics") },
                                onOpenVpnSettings = { openSettingsSafe(Settings.ACTION_VPN_SETTINGS) },
                                onToggleVpn = {
                                    if (vpnStatus.running) GuardVpnService.stop(this@MainActivity)
                                    else startShieldWithPermissions()
                                },
                                onSelectMode = { mode -> viewModel.setVpnMode(mode) },
                                onToggleTheme = { viewModel.toggleTheme() },
                                onToggleAlerts = { viewModel.setAlertsEnabled(it) },
                                onSelectSim = { subId -> viewModel.selectSim(subId) },
                                onRefreshCellular = { viewModel.refreshCellular() },
                                onOpenMobileNetworkSettings = { openSettingsSafe(Settings.ACTION_DATA_ROAMING_SETTINGS) },
                                onOpenOperatorSettings = { openSettingsSafe(Settings.ACTION_NETWORK_OPERATOR_SETTINGS) },
                                onOpenAirplaneSettings = { openSettingsSafe(Settings.ACTION_AIRPLANE_MODE_SETTINGS) },
                                onOpenWifiCallingSettings = { openSettingsSafe("android.settings.WIFI_CALLING_SETTINGS") },
                                onRequestBatteryOptimization = { requestIgnoreBatteryOptimization() },
                                onOpenAppSettings = { openAppDetails() },
                                onOpenSuite = { showSuite = true },
                                onNavigateTab = { selectedTab = it }
                            )

                            1 -> WifiAuditScreen(
                                report = wifiReport,
                                scanning = wifiScanning,
                                history = scanHistory,
                                onRunAudit = { viewModel.runWifiAudit(triggerScan = true) },
                                onRequestLocation = {
                                    val perms = buildList {
                                        add(Manifest.permission.ACCESS_FINE_LOCATION)
                                        add(Manifest.permission.ACCESS_COARSE_LOCATION)
                                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                                            add(Manifest.permission.NEARBY_WIFI_DEVICES)
                                        }
                                    }.toTypedArray()
                                    ActivityCompat.requestPermissions(this@MainActivity, perms, REQ_LOCATION)
                                }
                            )

                            2 -> LanScannerScreen(
                                subnetLabel = lanSubnet,
                                devices = lanDevices,
                                scanning = lanScanning,
                                progress = lanProgress,
                                portScanningIp = portScanningIp,
                                customPortResult = customPortResult,
                                history = scanHistory,
                                onScanLan = { viewModel.scanLan() },
                                onScanPorts = { ip, isCustom -> viewModel.scanPortsForDevice(ip, isCustom) },
                                onSaveDeviceMeta = { ip, label, trusted -> viewModel.updateDeviceTrustAndLabel(ip, label, trusted) }
                            )

                            3 -> FirewallScreen(
                                config = config,
                                vpnStatus = vpnStatus,
                                apps = installedApps,
                                appsLoading = appsLoading,
                                logs = logs,
                                updatingBlocklist = updatingBlocklist,
                                blocklistMessage = blocklistMsg,
                                onToggleAppBlocked = { pkg, blocked -> viewModel.toggleAppBlocked(pkg, blocked) },
                                onToggleAppBypassed = { pkg, bypassed -> viewModel.toggleAppBypassed(pkg, bypassed) },
                                onSwitchModeAndStart = { mode -> switchModeAndStart(mode) },
                                onSelectResolver = { viewModel.toggleDnsResolver(it) },
                                onSelectAllResolvers = { viewModel.selectAllResolvers() },
                                onResetResolvers = { viewModel.resetResolversToDefault() },
                                onToggleDoh = { viewModel.setDohEnabled(it) },
                                onToggleAutoUpdate = { viewModel.setAutoUpdateBlocklist(it) },
                                onToggleAggressiveAdBlock = { viewModel.setAggressiveAdBlock(it) },
                                onToggleBlockSvcb = { viewModel.setBlockHttpsSvcb(it) },
                                onToggleCategory = { viewModel.toggleCategory(it) },
                                onAddBlockDomain = { viewModel.addBlockDomain(it) },
                                onRemoveBlockDomain = { viewModel.removeBlockDomain(it) },
                                onAddAllowDomain = { viewModel.addAllowDomain(it) },
                                onRemoveAllowDomain = { viewModel.removeAllowDomain(it) },
                                onTestDomain = { viewModel.testDomainRule(it) },
                                onUpdateCommunityList = { viewModel.updateCommunityBlocklist() },
                                onExportBackupJson = { shareText(viewModel.exportBackupJson(), "application/json", "OneGuard Rules Backup") },
                                onImportBackupJson = { viewModel.importBackupJson(it) },
                                onClearLogs = { viewModel.clearTrafficLogs() },
                                onShareCsv = { shareText(viewModel.exportLogsCsv(), "text/csv", "OneGuard Traffic Log") }
                            )

                            4 -> DiagnosticsScreen(
                                tlsReport = tlsReport,
                                tlsLoading = tlsLoading,
                                pingReport = pingReport,
                                pingRunning = pingRunning,
                                tracerouteReport = tracerouteReport,
                                tracerouteRunning = tracerouteRunning,
                                dnsCompareReport = dnsReport,
                                dnsCompareLoading = dnsLoading,
                                multiSpeedReport = multiSpeedReport,
                                downloadReport = downloadReport,
                                proxyReport = proxyReport,
                                proxyTesting = proxyTesting,
                                publicIpReport = ipReport,
                                headerReport = headerReport,
                                whoisReport = whoisReport,
                                ipHeaderLoading = ipHeaderLoading,
                                linkHealth = linkHealth,
                                dualLinkEnabled = config.dualLinkDownloadEnabled,
                                onToggleDualLink = { viewModel.setDualLinkDownload(it) },
                                onInspectTls = { host, port -> viewModel.inspectTls(host, port) },
                                onRunPing = { host -> viewModel.runPing(host) },
                                onRunTraceroute = { host -> viewModel.runTraceroute(host) },
                                onCompareDns = { domain -> viewModel.compareDns(domain) },
                                onRunMultiSpeed = { streams -> viewModel.runMultiStreamSpeedTest(streams) },
                                onDownloadMultiStream = { url, streams, maxMbps -> viewModel.downloadFileMultiStream(url, streams, maxMbps) },
                                onTestProxy = { proto, h, p, u, pw -> viewModel.testResidentialProxy(proto, h, p, u, pw) },
                                onCheckCurrentExit = { viewModel.checkCurrentExitResidential() },
                                onCheckPublicIp = { viewModel.checkPublicIp() },
                                onAuditHeaders = { url -> viewModel.auditHeaders(url) },
                                onLookupWhois = { domain -> viewModel.lookupWhois(domain) }
                            )
                        }
                    }
                }
            }
        }
    }

    private fun openSettingsSafe(action: String) {
        try { startActivity(Intent(action)) } catch (_: Exception) {
            try { startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS)) } catch (_: Exception) {}
        }
    }

    private fun requestIgnoreBatteryOptimization() {
        try {
            startActivity(Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply { data = Uri.parse("package:$packageName") })
        } catch (_: Exception) { openAppDetails() }
    }

    private fun openAppDetails() {
        openAppDetailsFor(packageName)
    }

    private fun openAppDetailsFor(pkg: String) {
        try {
            startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply { data = Uri.parse("package:$pkg") })
        } catch (_: Exception) {}
    }

    @Suppress("DEPRECATION")
    private fun launchApkPicker() {
        try {
            val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                type = "application/vnd.android.package-archive"
                putExtra(Intent.EXTRA_MIME_TYPES, arrayOf("application/vnd.android.package-archive", "application/octet-stream"))
            }
            startActivityForResult(intent, REQ_PICK_APK)
        } catch (_: Throwable) {}
    }

    @Suppress("DEPRECATION")
    private fun launchShredFilesPicker() {
        try {
            val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                addCategory(Intent.CATEGORY_OPENABLE)
                type = "*/*"
                putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
            }
            startActivityForResult(intent, REQ_SHRED_FILES)
        } catch (_: Throwable) {}
    }

    @Suppress("DEPRECATION")
    private fun launchJunkFolderPicker() {
        try {
            val intent = Intent(Intent.ACTION_OPEN_DOCUMENT_TREE).apply {
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
            }
            startActivityForResult(intent, REQ_SCAN_JUNK_FOLDER)
        } catch (_: Throwable) {}
    }

    private fun shareText(content: String, mimeType: String, title: String) {
        startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).apply {
            type = mimeType; putExtra(Intent.EXTRA_SUBJECT, title); putExtra(Intent.EXTRA_TEXT, content)
        }, title))
    }
}
