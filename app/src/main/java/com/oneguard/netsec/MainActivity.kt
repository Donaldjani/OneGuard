package com.oneguard.netsec

import android.Manifest
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Build
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Wifi
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.oneguard.netsec.data.VpnMode
import com.oneguard.netsec.ui.MainViewModel
import com.oneguard.netsec.ui.screens.DashboardScreen
import com.oneguard.netsec.ui.screens.DiagnosticsScreen
import com.oneguard.netsec.ui.screens.FirewallScreen
import com.oneguard.netsec.ui.screens.LanScannerScreen
import com.oneguard.netsec.ui.screens.WifiAuditScreen
import com.oneguard.netsec.ui.theme.GuardColors
import com.oneguard.netsec.ui.theme.OneGuardTheme
import com.oneguard.netsec.vpn.GuardVpnService

private data class NavTab(val label: String, val icon: ImageVector)

class MainActivity : ComponentActivity() {

    private val viewModel: MainViewModel by viewModels()

    override fun onResume() {
        super.onResume()
        viewModel.refreshBatteryState()
        viewModel.refreshCellular()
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

            OneGuardTheme(mode = config.themeMode) {
                var selectedTab by rememberSaveable { mutableIntStateOf(0) }

                val vpnStatus by viewModel.vpnStatus.collectAsStateWithLifecycle()
                val stats by viewModel.trafficStats.collectAsStateWithLifecycle()
                val logs by viewModel.trafficLogs.collectAsStateWithLifecycle()
                val scanHistory by viewModel.scanHistory.collectAsStateWithLifecycle()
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

                val vpnConsentLauncher = rememberLauncherForActivityResult(
                    ActivityResultContracts.StartActivityForResult()
                ) { result ->
                    if (result.resultCode == RESULT_OK) {
                        GuardVpnService.start(this)
                    }
                }

                val notifPermissionLauncher = rememberLauncherForActivityResult(
                    ActivityResultContracts.RequestPermission()
                ) {
                    val prep = VpnService.prepare(this)
                    if (prep != null) vpnConsentLauncher.launch(prep)
                    else GuardVpnService.start(this)
                }

                val locationLauncher = rememberLauncherForActivityResult(
                    ActivityResultContracts.RequestMultiplePermissions()
                ) {
                    viewModel.runWifiAudit(triggerScan = true)
                    viewModel.refreshCellular()
                }

                fun startShieldWithPermissions() {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                    } else {
                        val prep = VpnService.prepare(this)
                        if (prep != null) vpnConsentLauncher.launch(prep)
                        else GuardVpnService.start(this)
                    }
                }

                fun switchModeAndStart(mode: VpnMode) {
                    viewModel.setVpnMode(mode)
                    if (!vpnStatus.running) {
                        startShieldWithPermissions()
                    }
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
                                    locationLauncher.launch(perms)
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
                                onSwitchModeAndStart = { mode -> switchModeAndStart(mode) },
                                onSelectResolver = { viewModel.setDnsResolver(it) },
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
        try {
            startActivity(Intent(action))
        } catch (_: Exception) {
            try { startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS)) } catch (_: Exception) {}
        }
    }

    private fun requestIgnoreBatteryOptimization() {
        try {
            startActivity(
                Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
                    data = Uri.parse("package:$packageName")
                }
            )
        } catch (_: Exception) {
            openAppDetails()
        }
    }

    private fun openAppDetails() {
        try {
            startActivity(
                Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                    data = Uri.parse("package:$packageName")
                }
            )
        } catch (_: Exception) {}
    }

    private fun shareText(content: String, mimeType: String, title: String) {
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = mimeType
            putExtra(Intent.EXTRA_SUBJECT, title)
            putExtra(Intent.EXTRA_TEXT, content)
        }
        startActivity(Intent.createChooser(intent, title))
    }
}
