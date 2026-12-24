package com.oneguard.netsec.ui

import android.app.Application
import android.os.PowerManager
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.oneguard.netsec.OneGuardApp
import com.oneguard.netsec.data.BlockCategory
import com.oneguard.netsec.data.DnsCompareReport
import com.oneguard.netsec.data.DnsResolver
import com.oneguard.netsec.data.HeaderAuditReport
import com.oneguard.netsec.data.InstalledAppInfo
import com.oneguard.netsec.data.LanDevice
import com.oneguard.netsec.data.PingReport
import com.oneguard.netsec.data.PublicIpReport
import com.oneguard.netsec.data.TlsInspectionReport
import com.oneguard.netsec.data.TrafficLogEntry
import com.oneguard.netsec.data.TrafficStats
import com.oneguard.netsec.data.VpnMode
import com.oneguard.netsec.data.VpnRuntimeStatus
import com.oneguard.netsec.data.WifiAuditReport
import com.oneguard.netsec.security.AppInventory
import com.oneguard.netsec.security.DiagnosticsEngine
import com.oneguard.netsec.security.LanScanner
import com.oneguard.netsec.security.WifiAuditor
import com.oneguard.netsec.vpn.GuardVpnService
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

data class GuardConfigUiState(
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

    val vpnStatus: StateFlow<VpnRuntimeStatus> = GuardVpnService.status
    val trafficLogs: StateFlow<List<TrafficLogEntry>> = app.trafficLogStore.entries
    val trafficStats: StateFlow<TrafficStats> = app.trafficLogStore.stats

    private val _config = MutableStateFlow(readConfigState())
    val config: StateFlow<GuardConfigUiState> = _config.asStateFlow()

    // Wi-Fi Auditor state
    private val _wifiReport = MutableStateFlow<WifiAuditReport?>(null)
    val wifiReport: StateFlow<WifiAuditReport?> = _wifiReport.asStateFlow()
    private val _wifiScanning = MutableStateFlow(false)
    val wifiScanning: StateFlow<Boolean> = _wifiScanning.asStateFlow()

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

    // Community blocklist update state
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

    private val _dnsCompareReport = MutableStateFlow<DnsCompareReport?>(null)
    val dnsCompareReport: StateFlow<DnsCompareReport?> = _dnsCompareReport.asStateFlow()
    private val _dnsCompareLoading = MutableStateFlow(false)
    val dnsCompareLoading: StateFlow<Boolean> = _dnsCompareLoading.asStateFlow()

    private val _publicIpReport = MutableStateFlow<PublicIpReport?>(null)
    val publicIpReport: StateFlow<PublicIpReport?> = _publicIpReport.asStateFlow()
    private val _headerReport = MutableStateFlow<HeaderAuditReport?>(null)
    val headerReport: StateFlow<HeaderAuditReport?> = _headerReport.asStateFlow()
    private val _ipHeaderLoading = MutableStateFlow(false)
    val ipHeaderLoading: StateFlow<Boolean> = _ipHeaderLoading.asStateFlow()

    init {
        refreshSubnetInfo()
        runWifiAudit(triggerScan = false)
        loadApps()
    }

    private fun readConfigState(): GuardConfigUiState {
        val pm = app.getSystemService(PowerManager::class.java)
        val ignoring = pm?.isIgnoringBatteryOptimizations(app.packageName) == true
        return GuardConfigUiState(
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
        app.syncBlocklistFromPrefs()
        _config.value = readConfigState()
    }

    fun addBlockDomain(domain: String) {
        prefs.addCustomBlock(domain)
        app.syncBlocklistFromPrefs()
        _config.value = readConfigState()
    }

    fun removeBlockDomain(domain: String) {
        prefs.removeCustomBlock(domain)
        app.syncBlocklistFromPrefs()
        _config.value = readConfigState()
    }

    fun addAllowDomain(domain: String) {
        prefs.addCustomAllow(domain)
        app.syncBlocklistFromPrefs()
        _config.value = readConfigState()
    }

    fun removeAllowDomain(domain: String) {
        prefs.removeCustomAllow(domain)
        app.syncBlocklistFromPrefs()
        _config.value = readConfigState()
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
                _blocklistMessage.value = "Updated · $count community domains active"
            }.onFailure { err ->
                _blocklistMessage.value = "Update failed: ${err.message ?: "offline"}"
            }
            _config.value = readConfigState()
            _updatingBlocklist.value = false
        }
    }

    fun clearTrafficLogs() {
        app.trafficLogStore.clear()
    }

    fun exportLogsCsv(): String = app.trafficLogStore.exportCsv()

    fun runWifiAudit(triggerScan: Boolean = true) {
        if (_wifiScanning.value) return
        viewModelScope.launch {
            _wifiScanning.value = true
            _wifiReport.value = wifiAuditor.runAudit(triggerScan)
            refreshSubnetInfo()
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

    fun clearCustomPortResult() {
        _customPortResult.value = null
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

    fun compareDns(domain: String) {
        viewModelScope.launch {
            _dnsCompareLoading.value = true
            _dnsCompareReport.value = diagnostics.compareDns(domain)
            _dnsCompareLoading.value = false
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

    fun computeOverallSecurityScore(): Int {
        val wifi = _wifiReport.value
        val vpn = vpnStatus.value
        val cfg = _config.value
        var score = 0

        // Wi-Fi component (up to 45 pts)
        score += if (wifi != null) (wifi.safetyScore * 0.45).toInt() else 30

        // Shield VPN component (up to 35 pts)
        if (vpn.running) {
            score += 28
            if (vpn.mode == VpnMode.DNS_SHIELD && cfg.dohEnabled) score += 7
            else if (vpn.mode == VpnMode.APP_FIREWALL) score += 7
        } else {
            if (cfg.dohEnabled) score += 10
            if (wifi?.privateDnsMode == "hostname") score += 12
        }

        // ColorOS keep-alive & LAN hygiene (up to 20 pts)
        score += if (cfg.batteryUnrestricted) 10 else 4
        val unknownLan = _lanDevices.value.count { it.isNewUnknown && !it.isTrusted }
        score += (10 - (unknownLan * 3)).coerceAtLeast(0)

        return score.coerceIn(0, 100)
    }
}
