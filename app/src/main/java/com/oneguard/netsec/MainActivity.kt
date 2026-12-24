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
            OneGuardTheme {
                var selectedTab by rememberSaveable { mutableIntStateOf(0) }

                val vpnStatus by viewModel.vpnStatus.collectAsStateWithLifecycle()
                val config by viewModel.config.collectAsStateWithLifecycle()
                val stats by viewModel.trafficStats.collectAsStateWithLifecycle()
                val logs by viewModel.trafficLogs.collectAsStateWithLifecycle()
                val wifiReport by viewModel.wifiReport.collectAsStateWithLifecycle()
                val wifiScanning by viewModel.wifiScanning.collectAsStateWithLifecycle()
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
                val dnsReport by viewModel.dnsCompareReport.collectAsStateWithLifecycle()
                val dnsLoading by viewModel.dnsCompareLoading.collectAsStateWithLifecycle()
                val ipReport by viewModel.publicIpReport.collectAsStateWithLifecycle()
                val headerReport by viewModel.headerReport.collectAsStateWithLifecycle()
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
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(innerPadding)
                    ) {
                        when (selectedTab) {
                            0 -> DashboardScreen(
                                securityScore = viewModel.computeOverallSecurityScore(),
                                vpnStatus = vpnStatus,
                                config = config,
                                stats = stats,
                                wifiReport = wifiReport,
                                lanDevices = lanDevices,
                                onToggleVpn = {
                                    if (vpnStatus.running) GuardVpnService.stop(this@MainActivity)
                                    else startShieldWithPermissions()
                                },
                                onSelectMode = { mode -> viewModel.setVpnMode(mode) },
                                onRequestBatteryOptimization = { requestIgnoreBatteryOptimization() },
                                onOpenAppSettings = { openAppDetails() },
                                onNavigateTab = { selectedTab = it }
                            )

                            1 -> WifiAuditScreen(
                                report = wifiReport,
                                scanning = wifiScanning,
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
                                onScanLan = { viewModel.scanLan() },
                                onScanPorts = { ip, isCustom -> viewModel.scanPortsForDevice(ip, isCustom) },
                                onSaveDeviceMeta = { ip, label, trusted ->
                                    viewModel.updateDeviceTrustAndLabel(ip, label, trusted)
                                }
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
                                onToggleCategory = { viewModel.toggleCategory(it) },
                                onAddBlockDomain = { viewModel.addBlockDomain(it) },
                                onRemoveBlockDomain = { viewModel.removeBlockDomain(it) },
                                onAddAllowDomain = { viewModel.addAllowDomain(it) },
                                onRemoveAllowDomain = { viewModel.removeAllowDomain(it) },
                                onUpdateCommunityList = { viewModel.updateCommunityBlocklist() },
                                onClearLogs = { viewModel.clearTrafficLogs() },
                                onShareCsv = { shareLogsCsv(viewModel.exportLogsCsv()) }
                            )

                            4 -> DiagnosticsScreen(
                                tlsReport = tlsReport,
                                tlsLoading = tlsLoading,
                                pingReport = pingReport,
                                pingRunning = pingRunning,
                                dnsCompareReport = dnsReport,
                                dnsCompareLoading = dnsLoading,
                                publicIpReport = ipReport,
                                headerReport = headerReport,
                                ipHeaderLoading = ipHeaderLoading,
                                onInspectTls = { host, port -> viewModel.inspectTls(host, port) },
                                onRunPing = { host -> viewModel.runPing(host) },
                                onCompareDns = { domain -> viewModel.compareDns(domain) },
                                onCheckPublicIp = { viewModel.checkPublicIp() },
                                onAuditHeaders = { url -> viewModel.auditHeaders(url) }
                            )
                        }
                    }
                }
            }
        }
    }

    private fun requestIgnoreBatteryOptimization() {
        try {
            val intent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
                data = Uri.parse("package:$packageName")
            }
            startActivity(intent)
        } catch (_: Exception) {
            openAppDetails()
        }
    }

    private fun openAppDetails() {
        try {
            val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                data = Uri.parse("package:$packageName")
            }
            startActivity(intent)
        } catch (_: Exception) {}
    }

    private fun shareLogsCsv(csv: String) {
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = "text/csv"
            putExtra(Intent.EXTRA_SUBJECT, "OneGuard Traffic Log")
            putExtra(Intent.EXTRA_TEXT, csv)
        }
        startActivity(Intent.createChooser(intent, "Export Traffic Log"))
    }
}
