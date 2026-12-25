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
import com.oneguard.netsec.data.AdaptiveModelStats
import com.oneguard.netsec.data.AdaptiveSensitivity
import com.oneguard.netsec.data.ApkScanReport
import com.oneguard.netsec.data.AppDataUsageItem
import com.oneguard.netsec.data.AppThreatItem
import com.oneguard.netsec.data.BleTrackerItem
import com.oneguard.netsec.data.BlockCategory
import com.oneguard.netsec.data.BlockDecision
import com.oneguard.netsec.data.DevicePostureReport
import com.oneguard.netsec.data.DeviceTelemetry
import com.oneguard.netsec.data.DnsCompareReport
import com.oneguard.netsec.data.DnsResolver
import com.oneguard.netsec.data.DomainRiskEvaluation
import com.oneguard.netsec.data.FullSuiteScanSummary
import com.oneguard.netsec.data.HeaderAuditReport
import com.oneguard.netsec.data.IdsAnomaly
import com.oneguard.netsec.data.InstalledAppInfo
import com.oneguard.netsec.data.JunkScanReport
import com.oneguard.netsec.data.LanDevice
import com.oneguard.netsec.data.LinkHealthSnapshot
import com.oneguard.netsec.data.NetworkProfile
import com.oneguard.netsec.data.OptimizerProfile
import com.oneguard.netsec.data.PhishingScanReport
import com.oneguard.netsec.data.PingReport
import com.oneguard.netsec.data.PrivacyScorecard
import com.oneguard.netsec.data.PublicIpReport
import com.oneguard.netsec.data.RiskLevel
import com.oneguard.netsec.data.RouterCheckReport
import com.oneguard.netsec.data.RuleSource
import com.oneguard.netsec.data.ScanHistoryEntry
import com.oneguard.netsec.data.ShieldSelfTestReport
import com.oneguard.netsec.data.ShredFileResult
import com.oneguard.netsec.data.ShredMode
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
import com.oneguard.netsec.security.AppThreatScanner
import com.oneguard.netsec.security.AuditReportExporter
import com.oneguard.netsec.security.BleTrackerScanner
import com.oneguard.netsec.security.CellularMonitor
import com.oneguard.netsec.security.CellularSignalSnapshot
import com.oneguard.netsec.security.DataUsageAuditor
import com.oneguard.netsec.security.DeviceOptimizer
import com.oneguard.netsec.security.DevicePostureAuditor
import com.oneguard.netsec.security.DiagnosticsEngine
import com.oneguard.netsec.security.EncryptedBackup
import com.oneguard.netsec.security.LanScanner
import com.oneguard.netsec.security.MultiStreamDownloadReport
import com.oneguard.netsec.security.MultiStreamDownloader
import com.oneguard.netsec.security.MultiStreamSpeedReport
import com.oneguard.netsec.security.PhishingScanner
import com.oneguard.netsec.security.ProxyProtocol
import com.oneguard.netsec.security.ResidentialProxyTestReport
import com.oneguard.netsec.security.ResidentialProxyTester
import com.oneguard.netsec.security.SecureFileShredder
import com.oneguard.netsec.security.ShieldSelfTest
import com.oneguard.netsec.security.SpeedNotificationService
import com.oneguard.netsec.security.WifiAuditor
import com.oneguard.netsec.security.WolAndRouterHelper
import com.oneguard.netsec.util.CrashReporter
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
    val hedgedDohEnabled: Boolean = true,
    val dotFallbackEnabled: Boolean = true,
    val autoStartOnAppOpen: Boolean = true,
    val autoStartOnBoot: Boolean = true,
    val biometricLockEnabled: Boolean = false,
    val screenshotShieldEnabled: Boolean = false,
    val captiveAutoPauseEnabled: Boolean = true,
    val dualLinkDownloadEnabled: Boolean = true,
    val realtimeAppScanEnabled: Boolean = true,
    val postureAlertsEnabled: Boolean = true,
    val lastFullScanAtMs: Long = 0L,
    val shredMode: ShredMode = ShredMode.DOD_3PASS,
    val optimizerProfile: OptimizerProfile = OptimizerProfile.BALANCED,
    val adaptiveSensitivity: AdaptiveSensitivity = AdaptiveSensitivity.BALANCED,
    val autoTrainEnabled: Boolean = true,
    val networkProfile: NetworkProfile = NetworkProfile.AUTO,
    val snoozeUntilMs: Long = 0L,
    val vpnMode: VpnMode = VpnMode.DNS_SHIELD,
    val resolver: DnsResolver = DnsResolver.CLOUDFLARE_SEC,
    val selectedResolvers: List<DnsResolver> = listOf(DnsResolver.CLOUDFLARE_SEC),
    val dohEnabled: Boolean = true,
    val blockCategories: Set<BlockCategory> = BlockCategory.entries.toSet(),
    val customBlockDomains: Set<String> = emptySet(),
    val customAllowDomains: Set<String> = emptySet(),
    val blockedPackages: Set<String> = emptySet(),
    val bypassedPackages: Set<String> = emptySet(),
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
    private val dataUsageAuditor = DataUsageAuditor(app)
    private val bleScanner = BleTrackerScanner(app)
    private val selfTester = ShieldSelfTest(app, prefs, app.blocklistEngine)

    val vpnStatus: StateFlow<VpnRuntimeStatus> = GuardVpnService.status
    val trafficLogs: StateFlow<List<TrafficLogEntry>> = app.trafficLogStore.entries
    val trafficStats: StateFlow<TrafficStats> = app.trafficLogStore.stats
    val scanHistory: StateFlow<List<ScanHistoryEntry>> = app.scanHistoryStore.items
    val idsAnomalies: StateFlow<List<IdsAnomaly>> = app.idsEngine.anomalies
    val linkHealth: StateFlow<LinkHealthSnapshot> = app.linkWatchdog.snapshot
    val speedMeterRunning: StateFlow<Boolean> = SpeedNotificationService.running

    private val _lastCrash = MutableStateFlow(CrashReporter.getLastCrash(app))
    val lastCrash: StateFlow<Pair<Long, String>?> = _lastCrash.asStateFlow()

    private val _config = MutableStateFlow(readConfigState())
    val config: StateFlow<GuardConfigUiState> = _config.asStateFlow()

    private val _wifiReport = MutableStateFlow<WifiAuditReport?>(null)
    val wifiReport: StateFlow<WifiAuditReport?> = _wifiReport.asStateFlow()
    private val _wifiScanning = MutableStateFlow(false)
    val wifiScanning: StateFlow<Boolean> = _wifiScanning.asStateFlow()

    private val _cellularSnapshot = MutableStateFlow(cellularMonitor.readSnapshot())
    val cellularSnapshot: StateFlow<CellularSignalSnapshot> = _cellularSnapshot.asStateFlow()
    private var selectedSimSubId: Int? = null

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

    private val _installedApps = MutableStateFlow<List<InstalledAppInfo>>(emptyList())
    val installedApps: StateFlow<List<InstalledAppInfo>> = _installedApps.asStateFlow()
    private val _appsLoading = MutableStateFlow(false)
    val appsLoading: StateFlow<Boolean> = _appsLoading.asStateFlow()

    private val _updatingBlocklist = MutableStateFlow(false)
    val updatingBlocklist: StateFlow<Boolean> = _updatingBlocklist.asStateFlow()
    private val _blocklistMessage = MutableStateFlow<String?>(null)
    val blocklistMessage: StateFlow<String?> = _blocklistMessage.asStateFlow()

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

    // v1.3.0 Suite states
    private val _selfTestReport = MutableStateFlow<ShieldSelfTestReport?>(null)
    val selfTestReport: StateFlow<ShieldSelfTestReport?> = _selfTestReport.asStateFlow()
    private val _selfTestLoading = MutableStateFlow(false)
    val selfTestLoading: StateFlow<Boolean> = _selfTestLoading.asStateFlow()

    private val _appUsage = MutableStateFlow<List<AppDataUsageItem>>(emptyList())
    val appUsage: StateFlow<List<AppDataUsageItem>> = _appUsage.asStateFlow()
    private val _hasUsageAccess = MutableStateFlow(dataUsageAuditor.hasUsageAccess())
    val hasUsageAccess: StateFlow<Boolean> = _hasUsageAccess.asStateFlow()

    private val _bleTrackers = MutableStateFlow<List<BleTrackerItem>>(emptyList())
    val bleTrackers: StateFlow<List<BleTrackerItem>> = _bleTrackers.asStateFlow()
    private val _bleScanning = MutableStateFlow(false)
    val bleScanning: StateFlow<Boolean> = _bleScanning.asStateFlow()
    private val _bleMessage = MutableStateFlow<String?>(null)
    val bleMessage: StateFlow<String?> = _bleMessage.asStateFlow()

    private val _phishingReport = MutableStateFlow<PhishingScanReport?>(null)
    val phishingReport: StateFlow<PhishingScanReport?> = _phishingReport.asStateFlow()

    private val _routerReport = MutableStateFlow<RouterCheckReport?>(null)
    val routerReport: StateFlow<RouterCheckReport?> = _routerReport.asStateFlow()
    private val _wolMessage = MutableStateFlow<String?>(null)
    val wolMessage: StateFlow<String?> = _wolMessage.asStateFlow()

    // v1.8.0 Autonomous Security Suite states
    private val _postureReport = MutableStateFlow<DevicePostureReport?>(null)
    val postureReport: StateFlow<DevicePostureReport?> = _postureReport.asStateFlow()
    private val _postureScanning = MutableStateFlow(false)
    val postureScanning: StateFlow<Boolean> = _postureScanning.asStateFlow()

    private val _appThreats = MutableStateFlow<List<AppThreatItem>>(emptyList())
    val appThreats: StateFlow<List<AppThreatItem>> = _appThreats.asStateFlow()
    private val _appThreatScanning = MutableStateFlow(false)
    val appThreatScanning: StateFlow<Boolean> = _appThreatScanning.asStateFlow()

    private val _apkScanReport = MutableStateFlow<ApkScanReport?>(null)
    val apkScanReport: StateFlow<ApkScanReport?> = _apkScanReport.asStateFlow()
    private val _apkScanning = MutableStateFlow(false)
    val apkScanning: StateFlow<Boolean> = _apkScanning.asStateFlow()

    private val _fullScanSummary = MutableStateFlow<FullSuiteScanSummary?>(null)
    val fullScanSummary: StateFlow<FullSuiteScanSummary?> = _fullScanSummary.asStateFlow()
    private val _fullScanning = MutableStateFlow(false)
    val fullScanning: StateFlow<Boolean> = _fullScanning.asStateFlow()

    // v1.9.0 Shredder, Optimizer & Adaptive Trainer states
    private val _deviceTelemetry = MutableStateFlow(DeviceOptimizer.readTelemetry(app))
    val deviceTelemetry: StateFlow<DeviceTelemetry> = _deviceTelemetry.asStateFlow()
    private val _optimizeMessage = MutableStateFlow<String?>(null)
    val optimizeMessage: StateFlow<String?> = _optimizeMessage.asStateFlow()
    private val _optimizing = MutableStateFlow(false)
    val optimizing: StateFlow<Boolean> = _optimizing.asStateFlow()

    private val _shredResults = MutableStateFlow<List<ShredFileResult>>(emptyList())
    val shredResults: StateFlow<List<ShredFileResult>> = _shredResults.asStateFlow()
    private val _pendingShredUris = MutableStateFlow<List<android.net.Uri>>(emptyList())
    val pendingShredUris: StateFlow<List<android.net.Uri>> = _pendingShredUris.asStateFlow()
    private val _shredding = MutableStateFlow(false)
    val shredding: StateFlow<Boolean> = _shredding.asStateFlow()
    private val _shredMessage = MutableStateFlow<String?>(null)
    val shredMessage: StateFlow<String?> = _shredMessage.asStateFlow()

    private val _junkReport = MutableStateFlow<JunkScanReport?>(null)
    val junkReport: StateFlow<JunkScanReport?> = _junkReport.asStateFlow()
    private val _junkScanning = MutableStateFlow(false)
    val junkScanning: StateFlow<Boolean> = _junkScanning.asStateFlow()

    private val _adaptiveStats = MutableStateFlow(app.adaptiveEngine.getStats())
    val adaptiveStats: StateFlow<AdaptiveModelStats> = _adaptiveStats.asStateFlow()
    private val _adaptiveEval = MutableStateFlow<DomainRiskEvaluation?>(null)
    val adaptiveEval: StateFlow<DomainRiskEvaluation?> = _adaptiveEval.asStateFlow()
    private val _trainingRunning = MutableStateFlow(false)
    val trainingRunning: StateFlow<Boolean> = _trainingRunning.asStateFlow()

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
        val req = NetworkRequest.Builder().addTransportType(NetworkCapabilities.TRANSPORT_WIFI).build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                runWifiAudit(triggerScan = true, recordHistory = true)
            }
        }
        try { cm.registerNetworkCallback(req, cb); wifiCallback = cb } catch (_: Exception) {}
    }

    override fun onCleared() {
        super.onCleared()
        wifiCallback?.let {
            try { app.getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(it) } catch (_: Exception) {}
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
            hedgedDohEnabled = prefs.hedgedDohEnabled,
            dotFallbackEnabled = prefs.dotFallbackEnabled,
            autoStartOnAppOpen = prefs.autoStartOnAppOpen,
            autoStartOnBoot = prefs.autoStartOnBoot,
            biometricLockEnabled = prefs.biometricLockEnabled,
            screenshotShieldEnabled = prefs.screenshotShieldEnabled,
            captiveAutoPauseEnabled = prefs.captiveAutoPauseEnabled,
            dualLinkDownloadEnabled = prefs.dualLinkDownloadEnabled,
            realtimeAppScanEnabled = prefs.realtimeAppScanEnabled,
            postureAlertsEnabled = prefs.postureAlertsEnabled,
            lastFullScanAtMs = prefs.lastFullScanAtMs,
            shredMode = prefs.shredMode,
            optimizerProfile = prefs.optimizerProfile,
            adaptiveSensitivity = prefs.adaptiveSensitivity,
            autoTrainEnabled = prefs.autoTrainEnabled,
            networkProfile = prefs.networkProfile,
            snoozeUntilMs = prefs.snoozeUntilMs,
            vpnMode = prefs.vpnMode,
            resolver = prefs.dnsResolver,
            selectedResolvers = prefs.dnsResolvers,
            dohEnabled = prefs.dohEnabled,
            blockCategories = prefs.blockCategories,
            customBlockDomains = prefs.customBlockDomains,
            customAllowDomains = prefs.customAllowDomains,
            blockedPackages = prefs.blockedPackages,
            bypassedPackages = prefs.bypassedPackages,
            builtinDomainCount = app.blocklistEngine.builtinCount(),
            communityDomainCount = app.blocklistEngine.communityCount(),
            communityUpdatedAt = prefs.communityUpdatedAt,
            batteryUnrestricted = ignoring
        )
    }

    fun refreshBatteryState() {
        _hasUsageAccess.value = dataUsageAuditor.hasUsageAccess()
        _deviceTelemetry.value = DeviceOptimizer.readTelemetry(app)
        _config.value = readConfigState()
    }

    fun toggleTheme() { prefs.themeMode = if (prefs.themeMode == ThemeMode.DARK) ThemeMode.LIGHT else ThemeMode.DARK; _config.value = readConfigState() }
    fun setAlertsEnabled(v: Boolean) { prefs.alertsEnabled = v; _config.value = readConfigState() }
    fun setAutoUpdateBlocklist(v: Boolean) { prefs.autoUpdateBlocklist = v; _config.value = readConfigState() }
    fun setBlockHttpsSvcb(v: Boolean) { prefs.blockHttpsSvcbBypass = v; _config.value = readConfigState() }
    fun setHedgedDoh(v: Boolean) { prefs.hedgedDohEnabled = v; _config.value = readConfigState() }
    fun setDotFallback(v: Boolean) { prefs.dotFallbackEnabled = v; _config.value = readConfigState() }
    fun setCaptiveAutoPause(v: Boolean) { prefs.captiveAutoPauseEnabled = v; _config.value = readConfigState() }
    fun setAutoStartOnAppOpen(v: Boolean) { prefs.autoStartOnAppOpen = v; _config.value = readConfigState() }
    fun setAutoStartOnBoot(v: Boolean) { prefs.autoStartOnBoot = v; _config.value = readConfigState() }
    fun setDualLinkDownload(v: Boolean) { prefs.dualLinkDownloadEnabled = v; _config.value = readConfigState() }
    fun setRealtimeAppScan(v: Boolean) { prefs.realtimeAppScanEnabled = v; _config.value = readConfigState() }
    fun setPostureAlerts(v: Boolean) { prefs.postureAlertsEnabled = v; _config.value = readConfigState() }
    fun setShredMode(mode: ShredMode) { prefs.shredMode = mode; _config.value = readConfigState() }
    fun setAdaptiveSensitivity(s: AdaptiveSensitivity) { prefs.adaptiveSensitivity = s; _config.value = readConfigState() }
    fun setAutoTrainEnabled(v: Boolean) { prefs.autoTrainEnabled = v; _config.value = readConfigState() }
    fun setBiometricLock(v: Boolean) { prefs.biometricLockEnabled = v; _config.value = readConfigState() }
    fun setScreenshotShield(v: Boolean) { prefs.screenshotShieldEnabled = v; _config.value = readConfigState() }

    fun applyOptimizerProfile(profile: OptimizerProfile) {
        prefs.optimizerProfile = profile
        prefs.hedgedDohEnabled = profile.hedgedDoh
        prefs.aggressiveAdBlock = profile.aggressiveAdBlock
        prefs.realtimeAppScanEnabled = profile.realtimeAppScan
        prefs.postureAlertsEnabled = profile.postureAlerts
        syncEngine()
        _config.value = readConfigState()
        GuardVpnService.reload(app)
        _optimizeMessage.value = "Applied profile: ${profile.label}"
    }

    fun setAggressiveAdBlock(enabled: Boolean) {
        prefs.aggressiveAdBlock = enabled
        syncEngine()
        _config.value = readConfigState()
        GuardVpnService.reload(app)
    }

    fun selectNetworkProfile(profile: NetworkProfile) {
        prefs.networkProfile = profile
        when (profile) {
            NetworkProfile.HOME_WIFI -> {
                prefs.dohEnabled = true; prefs.hedgedDohEnabled = true; prefs.aggressiveAdBlock = false
            }
            NetworkProfile.PUBLIC_WIFI -> {
                prefs.dohEnabled = true; prefs.hedgedDohEnabled = true; prefs.dotFallbackEnabled = true
                prefs.aggressiveAdBlock = true; prefs.alertsEnabled = true
            }
            NetworkProfile.MOBILE_5G -> {
                prefs.dohEnabled = true; prefs.aggressiveAdBlock = true; prefs.blockHttpsSvcbBypass = true
            }
            NetworkProfile.AUTO -> {}
        }
        syncEngine()
        _config.value = readConfigState()
        GuardVpnService.reload(app)
    }

    fun activateLockdownPreset() {
        prefs.dohEnabled = true
        prefs.hedgedDohEnabled = true
        prefs.dotFallbackEnabled = true
        prefs.aggressiveAdBlock = true
        prefs.blockHttpsSvcbBypass = true
        prefs.blockCategories = BlockCategory.entries.toSet()
        prefs.alertsEnabled = true
        syncEngine()
        _config.value = readConfigState()
        GuardVpnService.reload(app)
    }

    fun snoozeAdBlockMinutes(minutes: Int) {
        prefs.snoozeUntilMs = if (minutes <= 0) 0L else System.currentTimeMillis() + minutes * 60_000L
        _config.value = readConfigState()
    }

    fun toggleSpeedMeter(enabled: Boolean) {
        if (enabled) SpeedNotificationService.start(app) else SpeedNotificationService.stop(app)
    }

    fun setVpnMode(mode: VpnMode) { prefs.vpnMode = mode; _config.value = readConfigState(); GuardVpnService.reload(app) }
    fun setDnsResolver(resolver: DnsResolver) { prefs.dnsResolver = resolver; _config.value = readConfigState(); GuardVpnService.refreshStatusNotification(app) }
    fun toggleDnsResolver(resolver: DnsResolver) { prefs.toggleDnsResolver(resolver); _config.value = readConfigState(); GuardVpnService.refreshStatusNotification(app) }
    fun selectAllResolvers() { prefs.dnsResolvers = DnsResolver.entries.toList(); _config.value = readConfigState(); GuardVpnService.refreshStatusNotification(app) }
    fun resetResolversToDefault() { prefs.dnsResolvers = listOf(DnsResolver.CLOUDFLARE_SEC); _config.value = readConfigState(); GuardVpnService.refreshStatusNotification(app) }
    fun setDohEnabled(enabled: Boolean) { prefs.dohEnabled = enabled; _config.value = readConfigState(); GuardVpnService.reload(app) }

    fun toggleCategory(category: BlockCategory) {
        val current = prefs.blockCategories.toMutableSet()
        if (category in current) current.remove(category) else current.add(category)
        prefs.blockCategories = current
        syncEngine()
        _config.value = readConfigState()
    }

    fun addBlockDomain(domain: String) { prefs.addCustomBlock(domain); syncEngine(); _config.value = readConfigState() }
    fun removeBlockDomain(domain: String) { prefs.removeCustomBlock(domain); syncEngine(); _config.value = readConfigState() }
    fun addAllowDomain(domain: String) { prefs.addCustomAllow(domain); syncEngine(); _config.value = readConfigState() }
    fun removeAllowDomain(domain: String) { prefs.removeCustomAllow(domain); syncEngine(); _config.value = readConfigState() }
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
    fun exportEncryptedBackup(passphrase: String): String = EncryptedBackup.encrypt(prefs.exportBackupJson(), passphrase)

    fun importBackupJson(raw: String): Result<String> {
        val res = prefs.importBackupJson(raw)
        if (res.isSuccess) { syncEngine(); _config.value = readConfigState(); loadApps(); GuardVpnService.reload(app) }
        return res
    }

    fun importEncryptedBackup(blob: String, passphrase: String): Result<String> {
        val dec = EncryptedBackup.decrypt(blob, passphrase)
        return dec.fold(
            onSuccess = { json -> importBackupJson(json) },
            onFailure = { Result.failure(it) }
        )
    }

    fun toggleAppBlocked(packageName: String, blocked: Boolean) {
        val wasBypassed = packageName in prefs.bypassedPackages
        prefs.setAppBlocked(packageName, blocked)
        _config.value = readConfigState()
        _installedApps.value = _installedApps.value
            .map { if (it.packageName == packageName) it.copy(blocked = blocked) else it }
            .sortedWith(compareByDescending<InstalledAppInfo> { it.blocked }.thenBy { it.isSystem }.thenBy { it.appName.lowercase() })
        if (vpnStatus.value.running) {
            if (vpnStatus.value.mode == VpnMode.APP_FIREWALL) {
                if (prefs.blockedPackages.isEmpty()) GuardVpnService.stop(app) else GuardVpnService.reload(app)
            } else if (wasBypassed && vpnStatus.value.mode == VpnMode.DNS_SHIELD) {
                GuardVpnService.reload(app)
            }
        }
    }

    fun toggleAppBypassed(packageName: String, bypassed: Boolean) {
        prefs.setAppBypassed(packageName, bypassed)
        _config.value = readConfigState()
        if (bypassed) {
            _installedApps.value = _installedApps.value
                .map { if (it.packageName == packageName) it.copy(blocked = false) else it }
                .sortedWith(compareByDescending<InstalledAppInfo> { it.blocked }.thenBy { it.isSystem }.thenBy { it.appName.lowercase() })
        }
        if (vpnStatus.value.running && vpnStatus.value.mode == VpnMode.DNS_SHIELD) {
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
                _blocklistMessage.value = "Synced feeds · $count domains active"
            }.onFailure { err ->
                _blocklistMessage.value = "Sync failed: ${err.message ?: "offline"}"
            }
            _config.value = readConfigState()
            _updatingBlocklist.value = false
        }
    }

    fun clearTrafficLogs() = app.trafficLogStore.clear()
    fun exportLogsCsv(): String = app.trafficLogStore.exportCsv()
    fun clearScanHistory() = app.scanHistoryStore.clear()
    fun clearIdsAnomalies() = app.idsEngine.clear()

    fun selectSim(subscriptionId: Int) { selectedSimSubId = subscriptionId; refreshCellular() }
    fun refreshCellular() { _cellularSnapshot.value = cellularMonitor.readSnapshot(selectedSimSubId) }

    fun runWifiAudit(triggerScan: Boolean = true, recordHistory: Boolean = true) {
        if (_wifiScanning.value) return
        viewModelScope.launch {
            _wifiScanning.value = true
            val report = wifiAuditor.runAudit(triggerScan)
            _wifiReport.value = report
            app.linkWatchdog.refresh(measureGateway = true)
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
        _lanSubnetLabel.value = if (ctx != null) "${ctx.deviceIp}/${ctx.prefixLength}" + (ctx.gatewayIp?.let { " · GW $it" } ?: "") else "Connect to Wi-Fi to scan local network"
    }

    fun scanLan() {
        if (_lanScanning.value) return
        viewModelScope.launch {
            _lanScanning.value = true
            _lanProgress.value = 0f
            refreshSubnetInfo()
            val devices = lanScanner.discoverDevices { progress, _ -> _lanProgress.value = progress }
            _lanDevices.value = devices
            val subnet = _lanSubnetLabel.value.substringBefore(" · ")
            if (devices.isNotEmpty()) {
                app.scanHistoryStore.addLanSnapshot(subnet, devices)
                val unknown = devices.count { it.isNewUnknown && !it.isTrusted }
                if (unknown > 0) app.alertNotifier.notifyUnknownLanDevices(unknown, subnet)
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
            if (isCustom) _customPortResult.value = LanDevice(ip, "", "Custom Host Scan", openPorts = ports)
            else _lanDevices.value = _lanDevices.value.map { if (it.ip == ip) it.copy(openPorts = ports) else it }
            _portScanningIp.value = null
        }
    }

    fun updateDeviceTrustAndLabel(ip: String, label: String, trusted: Boolean) {
        prefs.saveLanDevice(ip, label, trusted)
        _lanDevices.value = _lanDevices.value.map { if (it.ip == ip) it.copy(customLabel = label, isTrusted = trusted, isNewUnknown = false) else it }
    }

    fun loadApps() {
        if (_appsLoading.value) return
        viewModelScope.launch { _appsLoading.value = true; _installedApps.value = appInventory.loadNetworkApps(prefs.blockedPackages); _appsLoading.value = false }
    }

    fun inspectTls(host: String, port: Int = 443) { viewModelScope.launch { _tlsLoading.value = true; _tlsReport.value = diagnostics.inspectTls(host, port); _tlsLoading.value = false } }
    fun runPing(host: String) { if (_pingRunning.value) return; viewModelScope.launch { _pingRunning.value = true; _pingReport.value = null; diagnostics.runPing(host, 6) { _pingReport.value = it }; _pingRunning.value = false } }
    fun runTraceroute(host: String) { if (_tracerouteRunning.value) return; viewModelScope.launch { _tracerouteRunning.value = true; _tracerouteReport.value = null; diagnostics.runTraceroute(host, 14) { _tracerouteReport.value = it }; _tracerouteRunning.value = false } }
    fun compareDns(domain: String) { viewModelScope.launch { _dnsCompareLoading.value = true; _dnsCompareReport.value = diagnostics.compareDns(domain); _dnsCompareLoading.value = false } }
    fun dismissLastCrash() {
        CrashReporter.clear(app)
        _lastCrash.value = null
    }

    fun refreshLinkHealth() {
        app.linkWatchdog.refresh()
    }

    fun getDiagnosticReport(): String {
        val bb = com.oneguard.netsec.util.ServiceBlackBox.dump(app).ifBlank { "(no events recorded yet)" }
        val lh = app.linkWatchdog.snapshot.value
        val st = vpnStatus.value
        return buildString {
            appendLine("OneGuard v1.9.0 Diagnostics")
            appendLine("Device: ${android.os.Build.MANUFACTURER} ${android.os.Build.MODEL} (SDK ${android.os.Build.VERSION.SDK_INT})")
            appendLine("VPN: running=${st.running}, mode=${st.mode.name}, lastError=${st.lastError ?: "none"}")
            appendLine("Links: wifi=${lh.wifiAvailable}(${lh.wifiInterface} ${lh.wifiDownMbps}M) cell=${lh.cellularAvailable}(${lh.cellularInterface} ${lh.cellularDownMbps}M)")
            appendLine("--- Service Black-Box Log ---")
            appendLine(bb)
        }
    }

    // ---- v1.9.0 Secure File Shredder ----
    fun queueShredUris(uris: List<android.net.Uri>) {
        if (uris.isNotEmpty()) _pendingShredUris.value = uris.distinct()
    }

    fun cancelPendingShred() {
        _pendingShredUris.value = emptyList()
    }

    fun confirmPendingShred() {
        val uris = _pendingShredUris.value
        _pendingShredUris.value = emptyList()
        shredSelectedFiles(uris)
    }

    fun shredSelectedFiles(uris: List<android.net.Uri>) {
        if (_shredding.value || uris.isEmpty()) return
        viewModelScope.launch {
            _shredding.value = true
            _shredMessage.value = null
            val results = SecureFileShredder.shredUris(app, uris, prefs.shredMode)
            _shredResults.value = results
            val ok = results.count { it.deleted }
            val bytes = results.filter { it.deleted }.sumOf { it.bytesOverwritten }
            _shredMessage.value = "Shredded $ok/${results.size} file(s) · ${SecureFileShredder.formatBytes(bytes)} overwritten (${prefs.shredMode.label})"
            // Remove shredded URIs from junk list if present
            val deletedSet = uris.map { it.toString() }.toSet()
            _junkReport.value = _junkReport.value?.let { rep ->
                val remaining = rep.candidates.filter { it.uriString !in deletedSet }
                rep.copy(candidates = remaining, totalReclaimableBytes = remaining.sumOf { it.sizeBytes })
            }
            _deviceTelemetry.value = DeviceOptimizer.readTelemetry(app)
            _shredding.value = false
        }
    }

    fun shredOneGuardCacheAndLogs(clearLogs: Boolean) {
        if (_shredding.value) return
        viewModelScope.launch {
            _shredding.value = true
            val (count, bytes) = SecureFileShredder.shredAppCacheAndTemp(app, prefs.shredMode)
            if (clearLogs) {
                app.trafficLogStore.clear()
                app.scanHistoryStore.clear()
                CrashReporter.clear(app)
                com.oneguard.netsec.util.ServiceBlackBox.clear(app)
            }
            _shredMessage.value = "Deep-cleaned $count cache/temp file(s) (${SecureFileShredder.formatBytes(bytes)})" +
                if (clearLogs) " + logs wiped" else ""
            _deviceTelemetry.value = DeviceOptimizer.readTelemetry(app)
            _shredding.value = false
        }
    }

    fun scanFolderForJunk(treeUri: android.net.Uri) {
        if (_junkScanning.value) return
        viewModelScope.launch {
            _junkScanning.value = true
            _junkReport.value = SecureFileShredder.scanFolderForJunk(app, treeUri)
            _junkScanning.value = false
        }
    }

    // ---- v1.9.0 Phone Usage Optimizer ----
    fun refreshDeviceTelemetry() {
        _deviceTelemetry.value = DeviceOptimizer.readTelemetry(app)
    }

    fun runDeepOptimize() {
        if (_optimizing.value) return
        viewModelScope.launch {
            _optimizing.value = true
            val (cleanedFiles, cleanedBytes) = SecureFileShredder.shredAppCacheAndTemp(app, ShredMode.QUICK_ZERO)
            try { System.gc() } catch (_: Throwable) {}
            if (prefs.autoTrainEnabled) {
                val blocked = trafficLogs.value.filter { it.blocked }.map { it.target }
                val allowed = trafficLogs.value.filter { !it.blocked }.map { it.target }
                app.adaptiveEngine.batchTrain(blocked, allowed, trafficLogs.value.size)
                prefs.adaptiveModelJson = app.adaptiveEngine.exportJson()
                _adaptiveStats.value = app.adaptiveEngine.getStats()
            }
            val tel = DeviceOptimizer.readTelemetry(app)
            _deviceTelemetry.value = tel
            _optimizeMessage.value = "Cleaned $cleanedFiles temp file(s) (${SecureFileShredder.formatBytes(cleanedBytes)}) · Health ${tel.healthScore}/100" +
                if (prefs.autoTrainEnabled) " · Model updated" else ""
            _optimizing.value = false
        }
    }

    // ---- v1.9.0 Adaptive On-Device Threat Trainer ----
    fun trainAdaptiveModelNow() {
        if (_trainingRunning.value) return
        viewModelScope.launch {
            _trainingRunning.value = true
            val blocked = trafficLogs.value.filter { it.blocked }.map { it.target } + prefs.customBlockDomains
            val allowed = trafficLogs.value.filter { !it.blocked }.map { it.target } + prefs.customAllowDomains
            val stats = app.adaptiveEngine.batchTrain(blocked, allowed, trafficLogs.value.size)
            prefs.adaptiveModelJson = app.adaptiveEngine.exportJson()
            _adaptiveStats.value = stats
            _trainingRunning.value = false
        }
    }

    fun evaluateDomainAdaptive(domain: String) {
        _adaptiveEval.value = app.adaptiveEngine.evaluateDomain(domain, prefs.adaptiveSensitivity)
    }

    fun trainDomainFeedback(domain: String, isThreat: Boolean, applyFirewallRule: Boolean = true) {
        val clean = domain.trim()
        if (clean.isBlank()) return
        app.adaptiveEngine.trainSample(clean, isThreat = isThreat)
        prefs.adaptiveModelJson = app.adaptiveEngine.exportJson()
        if (applyFirewallRule) {
            if (isThreat) prefs.addCustomBlock(clean) else prefs.addCustomAllow(clean)
            syncEngine()
            _config.value = readConfigState()
        }
        _adaptiveStats.value = app.adaptiveEngine.getStats()
        _adaptiveEval.value = app.adaptiveEngine.evaluateDomain(clean, prefs.adaptiveSensitivity)
    }

    fun exportAdaptiveModelJson(): String = app.adaptiveEngine.exportJson()

    fun resetAdaptiveModel() {
        app.adaptiveEngine.reset()
        prefs.adaptiveModelJson = ""
        _adaptiveStats.value = app.adaptiveEngine.getStats()
        _adaptiveEval.value = null
    }

    fun runDevicePostureAudit(notifyOnCritical: Boolean = false) {
        if (_postureScanning.value) return
        viewModelScope.launch {
            _postureScanning.value = true
            val report = DevicePostureAuditor.audit(
                context = app,
                shieldRunning = vpnStatus.value.running,
                dohEnabled = prefs.dohEnabled
            )
            _postureReport.value = report
            if (notifyOnCritical) {
                val crit = report.checks.firstOrNull { it.level == RiskLevel.CRITICAL }
                if (crit != null) {
                    app.alertNotifier.notifyPostureWarning(crit.title, crit.detail)
                }
            }
            _postureScanning.value = false
        }
    }

    fun scanInstalledAppThreats(includeSystem: Boolean = false) {
        if (_appThreatScanning.value) return
        viewModelScope.launch {
            _appThreatScanning.value = true
            _appThreats.value = AppThreatScanner.scanInstalledApps(app, includeSystem = includeSystem)
            _appThreatScanning.value = false
        }
    }

    fun scanApkFile(uri: android.net.Uri) {
        if (_apkScanning.value) return
        viewModelScope.launch {
            _apkScanning.value = true
            _apkScanReport.value = AppThreatScanner.scanApkUri(app, uri)
            _apkScanning.value = false
        }
    }

    fun runFullSecurityScan() {
        if (_fullScanning.value) return
        viewModelScope.launch {
            _fullScanning.value = true
            _postureScanning.value = true
            _appThreatScanning.value = true
            _selfTestLoading.value = true

            val posture = DevicePostureAuditor.audit(
                context = app,
                shieldRunning = vpnStatus.value.running,
                dohEnabled = prefs.dohEnabled
            )
            val threats = AppThreatScanner.scanInstalledApps(app, includeSystem = false)
            val selfTest = selfTester.run()

            _postureReport.value = posture
            _appThreats.value = threats
            _selfTestReport.value = selfTest

            val highRisk = threats.count { it.level == RiskLevel.CRITICAL }
            val warnApps = threats.count { it.level == RiskLevel.WARNING }
            val postureIssues = posture.checks.count { it.level == RiskLevel.CRITICAL || it.level == RiskLevel.WARNING }
            val appPenalty = (highRisk * 18 + warnApps * 5).coerceAtMost(45)
            val combinedScore = ((posture.score * 0.45 + selfTest.score * 0.35 + (100 - appPenalty) * 0.20)).toInt().coerceIn(0, 100)
            val grade = when {
                combinedScore >= 90 -> "A"
                combinedScore >= 78 -> "B"
                combinedScore >= 62 -> "C"
                combinedScore >= 45 -> "D"
                else -> "F"
            }
            val now = System.currentTimeMillis()
            prefs.lastFullScanAtMs = now
            _config.value = readConfigState()
            _fullScanSummary.value = FullSuiteScanSummary(
                timestampMs = now,
                overallScore = combinedScore,
                grade = grade,
                highRiskApps = highRisk,
                warningApps = warnApps,
                totalAppsScanned = threats.size,
                postureIssues = postureIssues,
                detectedSuitesCount = posture.installedSuites.size
            )

            _postureScanning.value = false
            _appThreatScanning.value = false
            _selfTestLoading.value = false
            _fullScanning.value = false
        }
    }

    fun runMultiStreamSpeedTest(streams: Int) {
        if (_multiSpeedReport.value?.running == true) return
        viewModelScope.launch {
            val dual = prefs.dualLinkDownloadEnabled
            val (wifiNet, cellNet) = if (dual) app.linkWatchdog.awaitDualLinks(2400L) else (null to null)
            val snap = app.linkWatchdog.snapshot.value
            multiDownloader.runParallelSpeedTest(
                streamCount = streams,
                wifiNetwork = wifiNet,
                cellularNetwork = cellNet,
                wifiIface = snap.wifiInterface,
                cellIface = snap.cellularInterface
            ) { _multiSpeedReport.value = it }
        }
    }

    fun downloadFileMultiStream(url: String, streams: Int, maxMbps: Int = 0) {
        if (_downloadReport.value?.running == true) return
        viewModelScope.launch {
            val dual = prefs.dualLinkDownloadEnabled
            val (wifiNet, cellNet) = if (dual) app.linkWatchdog.awaitDualLinks(2400L) else (null to null)
            val snap = app.linkWatchdog.snapshot.value
            multiDownloader.downloadFile(
                rawUrl = url,
                requestedStreams = streams,
                maxMbps = maxMbps,
                wifiNetwork = wifiNet,
                cellularNetwork = cellNet,
                wifiIface = snap.wifiInterface,
                cellIface = snap.cellularInterface
            ) { _downloadReport.value = it }
        }
    }

    fun checkPublicIp() { viewModelScope.launch { _ipHeaderLoading.value = true; _publicIpReport.value = diagnostics.checkPublicIpAndLeak(); _ipHeaderLoading.value = false } }
    fun auditHeaders(url: String) { viewModelScope.launch { _ipHeaderLoading.value = true; _headerReport.value = diagnostics.auditHttpHeaders(url); _ipHeaderLoading.value = false } }
    fun lookupWhois(domain: String) { viewModelScope.launch { _ipHeaderLoading.value = true; _whoisReport.value = diagnostics.lookupWhoisRdap(domain); _ipHeaderLoading.value = false } }

    fun testResidentialProxy(protocol: ProxyProtocol, host: String, port: Int, username: String, password: String) {
        if (_proxyTesting.value) return
        viewModelScope.launch { _proxyTesting.value = true; _proxyTestReport.value = ResidentialProxyTester.testProxy(protocol, host, port, username, password); _proxyTesting.value = false }
    }

    fun checkCurrentExitResidential() {
        if (_proxyTesting.value) return
        viewModelScope.launch { _proxyTesting.value = true; _proxyTestReport.value = ResidentialProxyTester.checkCurrentExitType(); _proxyTesting.value = false }
    }

    fun runSelfTest() {
        if (_selfTestLoading.value) return
        viewModelScope.launch { _selfTestLoading.value = true; _selfTestReport.value = selfTester.run(); _selfTestLoading.value = false }
    }

    fun loadAppUsage(days: Int = 7) {
        _hasUsageAccess.value = dataUsageAuditor.hasUsageAccess()
        if (!_hasUsageAccess.value) return
        viewModelScope.launch { _appUsage.value = dataUsageAuditor.loadUsage(days) }
    }

    fun scanBleTrackers() {
        if (_bleScanning.value) return
        viewModelScope.launch {
            _bleScanning.value = true
            _bleMessage.value = null
            bleScanner.scanOnce(4500L)
                .onSuccess { list -> _bleTrackers.value = list; if (list.isEmpty()) _bleMessage.value = "No known tracker beacons detected nearby." }
                .onFailure { err -> _bleMessage.value = err.message ?: "BLE scan unavailable." }
            _bleScanning.value = false
        }
    }

    fun scanPhishing(url: String) { viewModelScope.launch { _phishingReport.value = PhishingScanner.scanLink(url, app.blocklistEngine, true) } }
    fun sendWol(mac: String) { viewModelScope.launch { val r = WolAndRouterHelper.sendWakeOnLan(mac); _wolMessage.value = r.getOrElse { it.message ?: "Failed" } } }
    fun checkRouter() { viewModelScope.launch { val gw = _wifiReport.value?.gatewayIp ?: "—"; _routerReport.value = WolAndRouterHelper.checkRouterSecurity(gw) } }

    fun computePrivacyScorecard(): PrivacyScorecard {
        val entries = trafficLogs.value
        val adHits = entries.count { it.source == RuleSource.BUILTIN_ADS || it.source == RuleSource.COMMUNITY }.toLong()
        val trackerHits = entries.count { it.source == RuleSource.BUILTIN_TRACKERS }.toLong()
        val telemetryHits = entries.count { it.source == RuleSource.BUILTIN_TELEMETRY }.toLong()
        val malwareHits = entries.count { it.source == RuleSource.BUILTIN_MALWARE }.toLong()
        val score = (100 - ((adHits + trackerHits + telemetryHits) / 4).toInt().coerceAtMost(35) - (malwareHits * 5).toInt().coerceAtMost(25)).coerceIn(0, 100)
        return PrivacyScorecard(score, trackerHits, telemetryHits, adHits, malwareHits, trafficStats.value.topBlockedDomains)
    }

    fun exportHtmlAuditReport(): String = AuditReportExporter.buildHtmlReport(
        overallScore = computeOverallSecurityScore(),
        wifi = _wifiReport.value,
        lanDevices = _lanDevices.value,
        stats = trafficStats.value,
        privacy = computePrivacyScorecard(),
        anomalies = idsAnomalies.value,
        selfTest = _selfTestReport.value
    )

    fun computeOverallSecurityScore(): Int {
        val wifi = _wifiReport.value
        val vpn = vpnStatus.value
        val cfg = _config.value
        var score = 0
        score += if (wifi != null) (wifi.safetyScore * 0.45).toInt() else 30
        if (vpn.running) {
            score += 28
            if (vpn.mode == VpnMode.DNS_SHIELD && cfg.dohEnabled) score += 7 else if (vpn.mode == VpnMode.APP_FIREWALL) score += 7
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
