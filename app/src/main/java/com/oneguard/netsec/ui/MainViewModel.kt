package com.oneguard.netsec.ui

import android.app.Application
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.PowerManager
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.oneguard.netsec.OneGuardApp
import com.oneguard.netsec.data.BlockCategory
import com.oneguard.netsec.data.BlockDecision
import com.oneguard.netsec.data.DnsCompareReport
import com.oneguard.netsec.data.DnsResolver
import com.oneguard.netsec.data.HeaderAuditReport
import com.oneguard.netsec.data.InstalledAppInfo
import com.oneguard.netsec.data.LanDevice
import com.oneguard.netsec.data.PingReport
import com.oneguard.netsec.data.PublicIpReport
import com.oneguard.netsec.data.ScanHistoryEntry
import com.oneguard.netsec.data.ThemeMode
import com.oneguard.netsec.data.TlsInspectionReport
import com.oneguard.netsec.data.TracerouteReport
import com.oneguard.netsec.data.TrafficLogEntry
import com.oneguard.netsec.data.TrafficStats
import com.oneguard.netsec.data.VpnMode
import com.oneguard.netsec.data.VpnRuntimeStatus
import com.oneguard.netsec.data.WhoisReport
import com.oneguard.netsec.data.WifiAuditReport
import com.oneguard.netsec.security.AppInventory
import com.oneguard.netsec.security.CellularMonitor
import com.oneguard.netsec.security.CellularSignalSnapshot
import com.oneguard.netsec.security.DiagnosticsEngine
import com.oneguard.netsec.security.LanScanner
import com.oneguard.netsec.security.MultiStreamDownloadReport
import com.oneguard.netsec.security.MultiStreamDownloader
import com.oneguard.netsec.security.MultiStreamSpeedReport
import com.oneguard.netsec.security.ProxyProtocol
import com.oneguard.netsec.security.ResidentialProxyTestReport
import com.oneguard.netsec.security.ResidentialProxyTester
import com.oneguard.netsec.security.WifiAuditor
import com.oneguard.netsec.vpn.GuardVpnService
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

data class GuardConfigUiState(
    val themeMode: ThemeMode = ThemeMode.DARK,
    val alertsEnabled: Boolean = true,
    val autoUpdateBlocklist: Boolean = true,
    val aggressiveAdBlock: Boolean = false,
    val blockHttpsSvcbBypass: Boolean = true,
    val vpnMode: VpnMode = VpnMode.DNS_SHIELD,
    val resolver: DnsResolver = DnsResolver.CLOUDFLARE_SEC,
    val dohEnabled: Boolean = true,
    val blockCategories: Set<BlockCategory> = BlockCategory.entries.toSet(),
    val customBlockDomains: Set<String> = emptySet(),
    val customAllowDomains: Set<String> = emptySet(),
    val blockedPackages: Set<String> = emptySet(),
    val builtinDomainCount: Int = 0,
    val communityDomainCount: Int = 0,
    val communityUpdatedAt: Long = 0L,
    val batteryUnrestricted: Boolean = false
)

class MainViewModel(application: Application) : AndroidViewModel(application) {

    private val app = application as OneGuardApp
    private val prefs = app.prefs
    private val wifiAuditor = WifiAuditor(app, prefs)
    private val lanScanner = LanScanner(app, prefs)
    private val diagnostics = DiagnosticsEngine(app)
    private val appInventory = AppInventory(app)
    private val cellularMonitor = CellularMonitor(app)
    private val multiDownloader = MultiStreamDownloader(app)

    val vpnStatus: StateFlow<VpnRuntimeStatus> = GuardVpnService.status
    val trafficLogs: StateFlow<List<TrafficLogEntry>> = app.trafficLogStore.entries
    val trafficStats: StateFlow<TrafficStats> = app.trafficLogStore.stats
    val scanHistory: StateFlow<List<ScanHistoryEntry>> = app.scanHistoryStore.items

    private val _config = MutableStateFlow(readConfigState())
    val config: StateFlow<GuardConfigUiState> = _config.asStateFlow()

    // Wi-Fi Auditor state
    private val _wifiReport = MutableStateFlow<WifiAuditReport?>(null)
    val wifiReport: StateFlow<WifiAuditReport?> = _wifiReport.asStateFlow()
    private val _wifiScanning = MutableStateFlow(false)
    val wifiScanning: StateFlow<Boolean> = _wifiScanning.asStateFlow()

    // Cellular Signal Monitor
    private val _cellularSnapshot = MutableStateFlow(cellularMonitor.readSnapshot())
    val cellularSnapshot: StateFlow<CellularSignalSnapshot> = _cellularSnapshot.asStateFlow()

    // LAN Scanner state
    private val _lanDevices = MutableStateFlow<List<LanDevice>>(emptyList())
    val lanDevices: StateFlow<List<LanDevice>> = _lanDevices.asStateFlow()
    private val _lanScanning = MutableStateFlow(false)
    val lanScanning: StateFlow<Boolean> = _lanScanning.asStateFlow()
    private val _lanProgress = MutableStateFlow(0f)
    val lanProgress: StateFlow<Float> = _lanProgress.asStateFlow()
    private val _lanSubnetLabel = MutableStateFlow("—")
    val lanSubnetLabel: StateFlow<String> = _lanSubnetLabel.asStateFlow()
    private val _portScanningIp = MutableStateFlow<String?>(null)
    val portScanningIp: StateFlow<String?> = _portScanningIp.asStateFlow()
    private val _customPortResult = MutableStateFlow<LanDevice?>(null)
    val customPortResult: StateFlow<LanDevice?> = _customPortResult.asStateFlow()

    // Installed apps
    private val _installedApps = MutableStateFlow<List<InstalledAppInfo>>(emptyList())
    val installedApps: StateFlow<List<InstalledAppInfo>> = _installedApps.asStateFlow()
    private val _appsLoading = MutableStateFlow(false)
    val appsLoading: StateFlow<Boolean> = _appsLoading.asStateFlow()

    // Blocklist update / backup status
    private val _updatingBlocklist = MutableStateFlow(false)
    val updatingBlocklist: StateFlow<Boolean> = _updatingBlocklist.asStateFlow()
    private val _blocklistMessage = MutableStateFlow<String?>(null)
    val blocklistMessage: StateFlow<String?> = _blocklistMessage.asStateFlow()

    // Diagnostics states
    private val _tlsReport = MutableStateFlow<TlsInspectionReport?>(null)
    val tlsReport: StateFlow<TlsInspectionReport?> = _tlsReport.asStateFlow()
    private val _tlsLoading = MutableStateFlow(false)
    val tlsLoading: StateFlow<Boolean> = _tlsLoading.asStateFlow()

    private val _pingReport = MutableStateFlow<PingReport?>(null)
    val pingReport: StateFlow<PingReport?> = _pingReport.asStateFlow()
    private val _pingRunning = MutableStateFlow(false)
    val pingRunning: StateFlow<Boolean> = _pingRunning.asStateFlow()

    private val _tracerouteReport = MutableStateFlow<TracerouteReport?>(null)
    val tracerouteReport: StateFlow<TracerouteReport?> = _tracerouteReport.asStateFlow()
    private val _tracerouteRunning = MutableStateFlow(false)
    val tracerouteRunning: StateFlow<Boolean> = _tracerouteRunning.asStateFlow()

    private val _dnsCompareReport = MutableStateFlow<DnsCompareReport?>(null)
    val dnsCompareReport: StateFlow<DnsCompareReport?> = _dnsCompareReport.asStateFlow()
    private val _dnsCompareLoading = MutableStateFlow(false)
    val dnsCompareLoading: StateFlow<Boolean> = _dnsCompareLoading.asStateFlow()

    private val _multiSpeedReport = MutableStateFlow<MultiStreamSpeedReport?>(null)
    val multiSpeedReport: StateFlow<MultiStreamSpeedReport?> = _multiSpeedReport.asStateFlow()

    private val _downloadReport = MutableStateFlow<MultiStreamDownloadReport?>(null)
    val downloadReport: StateFlow<MultiStreamDownloadReport?> = _downloadReport.asStateFlow()

    private val _publicIpReport = MutableStateFlow<PublicIpReport?>(null)
    val publicIpReport: StateFlow<PublicIpReport?> = _publicIpReport.asStateFlow()
    private val _headerReport = MutableStateFlow<HeaderAuditReport?>(null)
    val headerReport: StateFlow<HeaderAuditReport?> = _headerReport.asStateFlow()
    private val _whoisReport = MutableStateFlow<WhoisReport?>(null)
    val whoisReport: StateFlow<WhoisReport?> = _whoisReport.asStateFlow()
    private val _ipHeaderLoading = MutableStateFlow(false)
    val ipHeaderLoading: StateFlow<Boolean> = _ipHeaderLoading.asStateFlow()

    private val _proxyTestReport = MutableStateFlow<ResidentialProxyTestReport?>(null)
    val proxyTestReport: StateFlow<ResidentialProxyTestReport?> = _proxyTestReport.asStateFlow()
    private val _proxyTesting = MutableStateFlow(false)
    val proxyTesting: StateFlow<Boolean> = _proxyTesting.asStateFlow()

    private var wifiCallback: ConnectivityManager.NetworkCallback? = null

    init {
        refreshSubnetInfo()
        runWifiAudit(triggerScan = false, recordHistory = false)
        loadApps()
        registerWifiAutoAuditCallback()
        if (prefs.autoUpdateBlocklist && app.blocklistEngine.shouldAutoRefresh(prefs.communityUpdatedAt)) {
            updateCommunityBlocklist()
        }
    }

    private fun registerWifiAutoAuditCallback() {
        val cm = app.getSystemService(ConnectivityManager::class.java) ?: return
        val req = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                runWifiAudit(triggerScan = true, recordHistory = true)
            }
        }
        try {
            cm.registerNetworkCallback(req, cb)
            wifiCallback = cb
        } catch (_: Exception) {}
    }

    override fun onCleared() {
        super.onCleared()
        wifiCallback?.let {
            try {
                app.getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(it)
            } catch (_: Exception) {}
        }
    }

    private fun readConfigState(): GuardConfigUiState {
        val pm = app.getSystemService(PowerManager::class.java)
        val ignoring = pm?.isIgnoringBatteryOptimizations(app.packageName) == true
        return GuardConfigUiState(
            themeMode = prefs.themeMode,
            alertsEnabled = prefs.alertsEnabled,
            autoUpdateBlocklist = prefs.autoUpdateBlocklist,
            aggressiveAdBlock = prefs.aggressiveAdBlock,
            blockHttpsSvcbBypass = prefs.blockHttpsSvcbBypass,
            vpnMode = prefs.vpnMode,
            resolver = prefs.dnsResolver,
            dohEnabled = prefs.dohEnabled,
            blockCategories = prefs.blockCategories,
            customBlockDomains = prefs.customBlockDomains,
            customAllowDomains = prefs.customAllowDomains,
            blockedPackages = prefs.blockedPackages,
            builtinDomainCount = app.blocklistEngine.builtinCount(),
            communityDomainCount = app.blocklistEngine.communityCount(),
            communityUpdatedAt = prefs.communityUpdatedAt,
            batteryUnrestricted = ignoring
        )
    }

    fun refreshBatteryState() {
        _config.value = readConfigState()
    }

    fun toggleTheme() {
        prefs.themeMode = if (prefs.themeMode == ThemeMode.DARK) ThemeMode.LIGHT else ThemeMode.DARK
        _config.value = readConfigState()
    }

    fun setAlertsEnabled(enabled: Boolean) {
        prefs.alertsEnabled = enabled
        _config.value = readConfigState()
    }

    fun setAutoUpdateBlocklist(enabled: Boolean) {
        prefs.autoUpdateBlocklist = enabled
        _config.value = readConfigState()
    }

    fun setAggressiveAdBlock(enabled: Boolean) {
        prefs.aggressiveAdBlock = enabled
        app.blocklistEngine.syncConfig(
            prefs.customAllowDomains,
            prefs.customBlockDomains,
            prefs.blockCategories,
            enabled
        )
        _config.value = readConfigState()
        GuardVpnService.reload(app)
    }

    fun setBlockHttpsSvcb(enabled: Boolean) {
        prefs.blockHttpsSvcbBypass = enabled
        _config.value = readConfigState()
    }

    fun setVpnMode(mode: VpnMode) {
        prefs.vpnMode = mode
        _config.value = readConfigState()
        GuardVpnService.reload(app)
    }

    fun setDnsResolver(resolver: DnsResolver) {
        prefs.dnsResolver = resolver
        _config.value = readConfigState()
        GuardVpnService.reload(app)
    }

    fun setDohEnabled(enabled: Boolean) {
        prefs.dohEnabled = enabled
        _config.value = readConfigState()
        GuardVpnService.reload(app)
    }

    fun toggleCategory(category: BlockCategory) {
        val current = prefs.blockCategories.toMutableSet()
        if (category in current) current.remove(category) else current.add(category)
        prefs.blockCategories = current
        syncEngine()
        _config.value = readConfigState()
    }

    fun addBlockDomain(domain: String) {
        prefs.addCustomBlock(domain)
        syncEngine()
        _config.value = readConfigState()
    }

    fun removeBlockDomain(domain: String) {
        prefs.removeCustomBlock(domain)
        syncEngine()
        _config.value = readConfigState()
    }

    fun addAllowDomain(domain: String) {
        prefs.addCustomAllow(domain)
        syncEngine()
        _config.value = readConfigState()
    }

    fun removeAllowDomain(domain: String) {
        prefs.removeCustomAllow(domain)
        syncEngine()
        _config.value = readConfigState()
    }

    fun testDomainRule(domain: String): BlockDecision = app.blocklistEngine.evaluate(domain)

    private fun syncEngine() {
        app.blocklistEngine.syncConfig(
            prefs.customAllowDomains,
            prefs.customBlockDomains,
            prefs.blockCategories,
            prefs.aggressiveAdBlock
        )
    }

    fun exportBackupJson(): String = prefs.exportBackupJson()

    fun importBackupJson(raw: String): Result<String> {
        val res = prefs.importBackupJson(raw)
        if (res.isSuccess) {
            syncEngine()
            _config.value = readConfigState()
            loadApps()
            GuardVpnService.reload(app)
        }
        return res
    }

    fun toggleAppBlocked(packageName: String, blocked: Boolean) {
        prefs.setAppBlocked(packageName, blocked)
        _config.value = readConfigState()
        _installedApps.value = _installedApps.value
            .map { if (it.packageName == packageName) it.copy(blocked = blocked) else it }
            .sortedWith(
                compareByDescending<InstalledAppInfo> { it.blocked }
                    .thenBy { it.isSystem }
                    .thenBy { it.appName.lowercase() }
            )
        if (vpnStatus.value.running && vpnStatus.value.mode == VpnMode.APP_FIREWALL) {
            GuardVpnService.reload(app)
        }
    }

    fun updateCommunityBlocklist() {
        if (_updatingBlocklist.value) return
        viewModelScope.launch {
            _updatingBlocklist.value = true
            _blocklistMessage.value = null
            val res = app.blocklistEngine.refreshCommunityList()
            res.onSuccess { count ->
                prefs.communityUpdatedAt = System.currentTimeMillis()
                prefs.communityDomainCount = count
                _blocklistMessage.value = "Synced 3 feeds · $count domains active"
            }.onFailure { err ->
                _blocklistMessage.value = "Sync failed: ${err.message ?: "offline"}"
            }
            _config.value = readConfigState()
            _updatingBlocklist.value = false
        }
    }

    fun clearTrafficLogs() {
        app.trafficLogStore.clear()
    }

    fun exportLogsCsv(): String = app.trafficLogStore.exportCsv()

    fun clearScanHistory() {
        app.scanHistoryStore.clear()
    }

    private var selectedSimSubId: Int? = null

    fun selectSim(subscriptionId: Int) {
        selectedSimSubId = subscriptionId
        refreshCellular()
    }

    fun refreshCellular() {
        _cellularSnapshot.value = cellularMonitor.readSnapshot(selectedSimSubId)
    }

    fun runWifiAudit(triggerScan: Boolean = true, recordHistory: Boolean = true) {
        if (_wifiScanning.value) return
        viewModelScope.launch {
            _wifiScanning.value = true
            val report = wifiAuditor.runAudit(triggerScan)
            _wifiReport.value = report
            if (recordHistory && report.connected) {
                app.scanHistoryStore.addWifiSnapshot(report)
                app.alertNotifier.evaluateAndNotifyWifi(report)
            }
            refreshSubnetInfo()
            refreshCellular()
            _wifiScanning.value = false
        }
    }

    fun refreshSubnetInfo() {
        val ctx = lanScanner.getSubnetContext()
        _lanSubnetLabel.value = if (ctx != null) {
            "${ctx.deviceIp}/${ctx.prefixLength}" + (ctx.gatewayIp?.let { " · GW $it" } ?: "")
        } else {
            "Connect to Wi-Fi to scan local network"
        }
    }

    fun scanLan() {
        if (_lanScanning.value) return
        viewModelScope.launch {
            _lanScanning.value = true
            _lanProgress.value = 0f
            refreshSubnetInfo()
            val devices = lanScanner.discoverDevices { progress, _ ->
                _lanProgress.value = progress
            }
            _lanDevices.value = devices
            val subnet = _lanSubnetLabel.value.substringBefore(" · ")
            if (devices.isNotEmpty()) {
                app.scanHistoryStore.addLanSnapshot(subnet, devices)
                val unknown = devices.count { it.isNewUnknown && !it.isTrusted }
                if (unknown > 0) {
                    app.alertNotifier.notifyUnknownLanDevices(unknown, subnet)
                }
            }
            _lanScanning.value = false
            _lanProgress.value = 1f
        }
    }

    fun scanPortsForDevice(ip: String, isCustom: Boolean = false) {
        if (_portScanningIp.value != null) return
        viewModelScope.launch {
            _portScanningIp.value = ip
            val ports = lanScanner.scanPorts(ip)
            if (isCustom) {
                _customPortResult.value = LanDevice(
                    ip = ip,
                    hostname = "",
                    deviceHint = "Custom Host Scan",
                    openPorts = ports
                )
            } else {
                _lanDevices.value = _lanDevices.value.map {
                    if (it.ip == ip) it.copy(openPorts = ports) else it
                }
            }
            _portScanningIp.value = null
        }
    }

    fun updateDeviceTrustAndLabel(ip: String, label: String, trusted: Boolean) {
        prefs.saveLanDevice(ip, label, trusted)
        _lanDevices.value = _lanDevices.value.map {
            if (it.ip == ip) it.copy(customLabel = label, isTrusted = trusted, isNewUnknown = false) else it
        }
    }

    fun loadApps() {
        if (_appsLoading.value) return
        viewModelScope.launch {
            _appsLoading.value = true
            _installedApps.value = appInventory.loadNetworkApps(prefs.blockedPackages)
            _appsLoading.value = false
        }
    }

    fun inspectTls(host: String, port: Int = 443) {
        viewModelScope.launch {
            _tlsLoading.value = true
            _tlsReport.value = diagnostics.inspectTls(host, port)
            _tlsLoading.value = false
        }
    }

    fun runPing(host: String) {
        if (_pingRunning.value) return
        viewModelScope.launch {
            _pingRunning.value = true
            _pingReport.value = null
            diagnostics.runPing(host, count = 6) { partial ->
                _pingReport.value = partial
            }
            _pingRunning.value = false
        }
    }

    fun runTraceroute(host: String) {
        if (_tracerouteRunning.value) return
        viewModelScope.launch {
            _tracerouteRunning.value = true
            _tracerouteReport.value = null
            diagnostics.runTraceroute(host, maxHops = 14) { partial ->
                _tracerouteReport.value = partial
            }
            _tracerouteRunning.value = false
        }
    }

    fun compareDns(domain: String) {
        viewModelScope.launch {
            _dnsCompareLoading.value = true
            _dnsCompareReport.value = diagnostics.compareDns(domain)
            _dnsCompareLoading.value = false
        }
    }

    fun runMultiStreamSpeedTest(streams: Int) {
        if (_multiSpeedReport.value?.running == true) return
        viewModelScope.launch {
            multiDownloader.runParallelSpeedTest(streamCount = streams) { report ->
                _multiSpeedReport.value = report
            }
        }
    }

    fun downloadFileMultiStream(url: String, streams: Int, maxMbps: Int = 0) {
        if (_downloadReport.value?.running == true) return
        viewModelScope.launch {
            multiDownloader.downloadFile(rawUrl = url, requestedStreams = streams, maxMbps = maxMbps) { report ->
                _downloadReport.value = report
            }
        }
    }

    fun checkPublicIp() {
        viewModelScope.launch {
            _ipHeaderLoading.value = true
            _publicIpReport.value = diagnostics.checkPublicIpAndLeak()
            _ipHeaderLoading.value = false
        }
    }

    fun auditHeaders(url: String) {
        viewModelScope.launch {
            _ipHeaderLoading.value = true
            _headerReport.value = diagnostics.auditHttpHeaders(url)
            _ipHeaderLoading.value = false
        }
    }

    fun lookupWhois(domain: String) {
        viewModelScope.launch {
            _ipHeaderLoading.value = true
            _whoisReport.value = diagnostics.lookupWhoisRdap(domain)
            _ipHeaderLoading.value = false
        }
    }

    fun testResidentialProxy(
        protocol: ProxyProtocol,
        host: String,
        port: Int,
        username: String,
        password: String
    ) {
        if (_proxyTesting.value) return
        viewModelScope.launch {
            _proxyTesting.value = true
            _proxyTestReport.value = ResidentialProxyTester.testProxy(protocol, host, port, username, password)
            _proxyTesting.value = false
        }
    }

    fun checkCurrentExitResidential() {
        if (_proxyTesting.value) return
        viewModelScope.launch {
            _proxyTesting.value = true
            _proxyTestReport.value = ResidentialProxyTester.checkCurrentExitType()
            _proxyTesting.value = false
        }
    }

    fun computeOverallSecurityScore(): Int {
        val wifi = _wifiReport.value
        val vpn = vpnStatus.value
        val cfg = _config.value
        var score = 0

        score += if (wifi != null) (wifi.safetyScore * 0.45).toInt() else 30

        if (vpn.running) {
            score += 28
            if (vpn.mode == VpnMode.DNS_SHIELD && cfg.dohEnabled) score += 7
            else if (vpn.mode == VpnMode.APP_FIREWALL) score += 7
        } else {
            if (cfg.dohEnabled) score += 10
            if (wifi?.privateDnsMode == "hostname") score += 12
        }

        score += if (cfg.batteryUnrestricted) 10 else 4
        val unknownLan = _lanDevices.value.count { it.isNewUnknown && !it.isTrusted }
        score += (10 - (unknownLan * 3)).coerceAtLeast(0)

        return score.coerceIn(0, 100)
    }
}
