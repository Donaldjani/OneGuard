package com.oneguard.netsec.vpn

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.Network
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import com.oneguard.netsec.MainActivity
import com.oneguard.netsec.OneGuardApp
import com.oneguard.netsec.R
import com.oneguard.netsec.data.BlockDecision
import com.oneguard.netsec.data.RiskLevel
import com.oneguard.netsec.data.RuleSource
import com.oneguard.netsec.data.TrafficType
import com.oneguard.netsec.data.VpnMode
import com.oneguard.netsec.data.VpnRuntimeStatus
import com.oneguard.netsec.util.ServiceBlackBox
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

class GuardVpnService : VpnService() {

    private var vpnInterface: ParcelFileDescriptor? = null
    private val running = AtomicBoolean(false)
    private var activeSessionFlag: AtomicBoolean? = null
    private var readerThread: Thread? = null
    private var linkWatchJob: Job? = null
    private val dnsWorkers = Executors.newFixedThreadPool(14) { r ->
        Thread(r, "OneGuard-DNS-Worker").apply { isDaemon = true }
    }
    private val dnsCache = DnsCache(maxEntries = 300)
    private val writeLock = Any()
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val recentFirewallLogs = HashMap<String, Long>()
    private var foregroundPromoted = false
    private var lastNotifDualLink: Boolean? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action ?: "null"
        return try {
            when (intent?.action) {
                ACTION_STOP -> {
                    ServiceBlackBox.log(this, "SVC_STOP")
                    stopShield()
                    stopForegroundSafe()
                    stopSelf()
                    START_NOT_STICKY
                }

                ACTION_RELOAD, ACTION_START, null -> {
                    ServiceBlackBox.log(this, "SVC_CMD action=$action sdk=${Build.VERSION.SDK_INT}")
                    val fgOk = startForegroundSafe()
                    if (!fgOk) {
                        abortWithError("Foreground service blocked by ColorOS/Android — check Notifications & tap Enable Shield again.")
                        return START_NOT_STICKY
                    }
                    startShield()
                    START_STICKY
                }

                ACTION_REFRESH_NOTIF -> {
                    val app = application as? OneGuardApp
                    if (running.get() && app != null) {
                        _status.value = _status.value.copy(activeResolver = app.prefs.dnsResolver)
                        refreshNotificationIfNeeded(app, force = true)
                    }
                    if (running.get()) START_STICKY else START_NOT_STICKY
                }

                else -> START_NOT_STICKY
            }
        } catch (t: Throwable) {
            ServiceBlackBox.log(this, "SVC_CMD_ERR ${t.javaClass.simpleName}: ${t.message}")
            abortWithError("VPN start error: ${t.javaClass.simpleName}: ${t.message}")
            START_NOT_STICKY
        }
    }

    private fun startForegroundSafe(): Boolean {
        val notification = buildNotification()
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                try {
                    startForeground(
                        NOTIF_ID,
                        notification,
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                    )
                    ServiceBlackBox.log(this, "SVC_FGS_OK type=specialUse")
                } catch (e: Throwable) {
                    ServiceBlackBox.log(this, "SVC_FGS_RETRY ${e.javaClass.simpleName}: ${e.message}")
                    startForeground(NOTIF_ID, notification)
                    ServiceBlackBox.log(this, "SVC_FGS_OK type=default")
                }
            } else {
                startForeground(NOTIF_ID, notification)
                ServiceBlackBox.log(this, "SVC_FGS_OK legacy")
            }
            foregroundPromoted = true
            true
        } catch (t: Throwable) {
            foregroundPromoted = false
            ServiceBlackBox.log(this, "SVC_FGS_FAIL ${t.javaClass.simpleName}: ${t.message}")
            _status.value = _status.value.copy(
                running = false,
                lastError = "FGS error: ${t.javaClass.simpleName}: ${t.message}"
            )
            false
        }
    }

    private fun stopForegroundSafe() {
        if (foregroundPromoted) {
            try {
                stopForeground(STOP_FOREGROUND_REMOVE)
            } catch (_: Throwable) {}
            foregroundPromoted = false
        }
    }

    private fun abortWithError(message: String) {
        ServiceBlackBox.log(this, "SVC_ABORT $message")
        val app = application as? OneGuardApp
        _status.value = VpnRuntimeStatus(
            running = false,
            mode = app?.prefs?.vpnMode ?: VpnMode.DNS_SHIELD,
            activeResolver = app?.prefs?.dnsResolver ?: com.oneguard.netsec.data.DnsResolver.CLOUDFLARE_SEC,
            dohEnabled = app?.prefs?.dohEnabled ?: true,
            blockedAppsCount = app?.prefs?.blockedPackages?.size ?: 0,
            lastError = message
        )
        stopTunnelOnly()
        stopForegroundSafe()
        try { stopSelf() } catch (_: Throwable) {}
    }

    private fun buildNotification(): Notification {
        val app = application as OneGuardApp
        val mode = app.prefs.vpnMode
        val resolver = app.prefs.dnsResolver
        val blockedCount = app.prefs.blockedPackages.size

        val openPending = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java).apply { flags = Intent.FLAG_ACTIVITY_SINGLE_TOP },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stopPending = PendingIntent.getService(
            this,
            1,
            Intent(this, GuardVpnService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val underlyingCount = listOfNotNull(
            app.linkWatchdog.getWifiNetwork(),
            app.linkWatchdog.getCellularNetwork()
        ).size
        val linkTag = if (underlyingCount >= 2) " · Dual-Link" else ""

        val text = when (mode) {
            VpnMode.DNS_SHIELD -> {
                val enc = if (app.prefs.dohEnabled) "DoH" else "UDP"
                val agg = if (app.prefs.aggressiveAdBlock) " · Aggressive" else ""
                val resList = app.prefs.dnsResolvers
                val resLabel = if (resList.size > 1) "${resList.size} DNS ${if (app.prefs.hedgedDohEnabled) "Racing" else "Failover"}" else resolver.displayName
                val bypassTag = app.prefs.bypassedPackages.size.takeIf { it > 0 }?.let { " · $it allowed" }.orEmpty()
                "DNS Shield · $resLabel ($enc)$agg$bypassTag$linkTag"
            }
            VpnMode.APP_FIREWALL -> {
                "App Firewall · Blocking $blockedCount app(s)$linkTag"
            }
        }

        return NotificationCompat.Builder(this, OneGuardApp.CHANNEL_VPN)
            .setSmallIcon(R.drawable.ic_shield_stat)
            .setContentTitle("OneGuard Protection Active")
            .setContentText(text)
            .setOngoing(true)
            .setSilent(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setContentIntent(openPending)
            .addAction(0, "Stop", stopPending)
            .build()
    }

    private fun startShield() {
        stopTunnelOnly()
        val app = application as OneGuardApp
        app.syncBlocklistFromPrefs()

        if (app.prefs.autoUpdateBlocklist &&
            app.blocklistEngine.shouldAutoRefresh(app.prefs.communityUpdatedAt)
        ) {
            serviceScope.launch {
                try {
                    app.blocklistEngine.refreshCommunityList().onSuccess { count ->
                        app.prefs.communityUpdatedAt = System.currentTimeMillis()
                        app.prefs.communityDomainCount = count
                    }
                } catch (_: Throwable) {}
            }
        }

        val mode = app.prefs.vpnMode
        val resolver = app.prefs.dnsResolver
        val doh = app.prefs.dohEnabled
        val blockedPkgs = app.prefs.blockedPackages.filter { it != packageName }

        try {
            if (mode == VpnMode.APP_FIREWALL) {
                if (blockedPkgs.isEmpty()) {
                    abortWithError("Select at least 1 app in Firewall → Apps to block first.")
                    return
                }
                val anyInstalled = blockedPkgs.any { pkg ->
                    try {
                        packageManager.getPackageInfo(pkg, 0)
                        true
                    } catch (_: Throwable) {
                        false
                    }
                }
                if (!anyInstalled) {
                    abortWithError("None of the selected apps are currently installed.")
                    return
                }
            }

            // Try IPv4+IPv6 first; if ColorOS kernel rejects IPv6 ULA route on establish(), retry IPv4-only!
            val pfd = try {
                buildVpnInterface(app, mode, blockedPkgs, includeIpv6 = true).establish()
            } catch (e: Throwable) {
                ServiceBlackBox.log(this, "SVC_ESTAB_IPV4_RETRY ${e.javaClass.simpleName}: ${e.message}")
                buildVpnInterface(app, mode, blockedPkgs, includeIpv6 = false).establish()
            }

            if (pfd == null) {
                abortWithError("VPN permission was not granted — tap Enable Shield again to approve.")
                return
            }

            ServiceBlackBox.log(this, "SVC_ESTAB_OK mode=${mode.name}")
            vpnInterface = pfd
            running.set(true)
            val sessionFlag = AtomicBoolean(true)
            activeSessionFlag = sessionFlag
            updateUnderlyingNetworks(app)

            _status.value = VpnRuntimeStatus(
                running = true,
                mode = mode,
                activeResolver = resolver,
                dohEnabled = doh,
                blockedAppsCount = blockedPkgs.size,
                startedAtMs = System.currentTimeMillis(),
                lastError = null
            )

            refreshNotificationIfNeeded(app, force = true)

            // Observe LinkHealthWatchdog changes so Android knows immediately when Wi-Fi or 5G changes
            linkWatchJob?.cancel()
            linkWatchJob = serviceScope.launch {
                try {
                    app.linkWatchdog.snapshot.collect {
                        if (running.get() && sessionFlag.get()) {
                            updateUnderlyingNetworks(app)
                            refreshNotificationIfNeeded(app, force = false)
                        }
                    }
                } catch (_: Throwable) {}
            }

            readerThread = Thread({
                runPacketLoop(pfd, mode, sessionFlag)
            }, "OneGuard-TUN-Loop").apply {
                isDaemon = true
                start()
            }
        } catch (t: Throwable) {
            abortWithError("${t.javaClass.simpleName}: ${t.message ?: "Failed to start VPN shield"}")
        }
    }

    private fun buildVpnInterface(
        app: OneGuardApp,
        mode: VpnMode,
        blockedPkgs: List<String>,
        includeIpv6: Boolean
    ): Builder {
        val builder = Builder()
            .setSession("OneGuard ${mode.label}")
            .setMtu(1500)
            .addAddress(VPN_CLIENT_IP, 32)
            .setBlocking(true)

        when (mode) {
            VpnMode.DNS_SHIELD -> {
                builder.addDnsServer(VPN_DNS_IP)
                builder.addRoute(VPN_DNS_IP, 32)
                if (includeIpv6) {
                    try {
                        builder.addAddress(VPN_CLIENT_IP6, 128)
                        builder.addDnsServer(VPN_DNS_IP6)
                        builder.addRoute(VPN_DNS_IP6, 128)
                    } catch (_: Throwable) {}
                }
                try {
                    builder.addDisallowedApplication(packageName)
                } catch (_: PackageManager.NameNotFoundException) {}
                app.prefs.bypassedPackages
                    .filter { it != packageName }
                    .forEach { pkg ->
                        try {
                            builder.addDisallowedApplication(pkg)
                        } catch (_: PackageManager.NameNotFoundException) {}
                    }
            }

            VpnMode.APP_FIREWALL -> {
                blockedPkgs.forEach { pkg ->
                    try {
                        builder.addAllowedApplication(pkg)
                    } catch (_: PackageManager.NameNotFoundException) {}
                }
                builder.addRoute("0.0.0.0", 0)
                if (includeIpv6) {
                    try {
                        builder.addAddress(VPN_CLIENT_IP6, 128)
                        builder.addRoute("::", 0)
                        builder.addDnsServer(VPN_DNS_IP6)
                    } catch (_: Throwable) {}
                }
                builder.addDnsServer(VPN_DNS_IP)
            }
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val nets = buildUnderlyingNetworksArray(app)
            if (nets != null) {
                try {
                    builder.setUnderlyingNetworks(nets)
                } catch (_: Throwable) {}
            }
        }
        return builder
    }

    private fun refreshNotificationIfNeeded(app: OneGuardApp, force: Boolean) {
        val dual = app.linkWatchdog.getWifiNetwork() != null && app.linkWatchdog.getCellularNetwork() != null
        if (!force && lastNotifDualLink == dual) return
        lastNotifDualLink = dual
        try {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
            nm?.notify(NOTIF_ID, buildNotification())
        } catch (_: Throwable) {}
    }

    private fun buildUnderlyingNetworksArray(app: OneGuardApp): Array<Network>? {
        val list = mutableListOf<Network>()
        app.linkWatchdog.getWifiNetwork()?.let { list.add(it) }
        app.linkWatchdog.getCellularNetwork()?.let { list.add(it) }
        return if (list.isNotEmpty()) list.toTypedArray() else null
    }

    private fun updateUnderlyingNetworks(app: OneGuardApp) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP_MR1 && running.get()) {
            try {
                val nets = buildUnderlyingNetworksArray(app)
                setUnderlyingNetworks(nets)
                ServiceBlackBox.log(this, "SVC_UNDERLYING count=${nets?.size ?: 0}")
            } catch (_: Throwable) {}
        }
    }

    private fun runPacketLoop(pfd: ParcelFileDescriptor, mode: VpnMode, sessionFlag: AtomicBoolean) {
        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        val buffer = ByteArray(32767)

        while (running.get() && sessionFlag.get()) {
            val readLen = try {
                input.read(buffer)
            } catch (_: Throwable) {
                break
            }
            if (readLen <= 0) continue

            // Never let a single malformed packet kill the entire app process
            try {
                val safeLen = readLen.coerceAtMost(buffer.size)
                val packetCopy = buffer.copyOfRange(0, safeLen)
                when (mode) {
                    VpnMode.DNS_SHIELD -> handleDnsShieldPacket(packetCopy, safeLen, output)
                    VpnMode.APP_FIREWALL -> handleFirewallPacket(packetCopy, safeLen)
                }
            } catch (_: Throwable) {
                // Skip malformed packet safely
            }
        }
    }

    private fun handleDnsShieldPacket(packet: ByteArray, length: Int, output: FileOutputStream) {
        val ipv4 = PacketParser.parseIpv4(packet, length)
        if (ipv4 != null) {
            if (ipv4.protocol != PacketParser.PROTO_UDP) return
            val udp = PacketParser.parseUdp(packet, ipv4.payloadOffset, ipv4.payloadLength) ?: return
            if (udp.dstPort != 53) return
            val end = (udp.payloadOffset + udp.payloadLength).coerceAtMost(length)
            if (udp.payloadOffset < 0 || udp.payloadOffset >= end) return
            val dnsBytes = packet.copyOfRange(udp.payloadOffset, end)
            processDnsQuery(dnsBytes, output) { respDns ->
                PacketParser.buildIpv4UdpResponse(ipv4.dstIp, ipv4.srcIp, udp.dstPort, udp.srcPort, respDns)
            }
            return
        }

        val ipv6 = PacketParser.parseIpv6(packet, length) ?: return
        if (ipv6.nextHeader != PacketParser.PROTO_UDP) return
        val udp = PacketParser.parseUdp(packet, ipv6.payloadOffset, ipv6.payloadLength) ?: return
        if (udp.dstPort != 53) return
        val end = (udp.payloadOffset + udp.payloadLength).coerceAtMost(length)
        if (udp.payloadOffset < 0 || udp.payloadOffset >= end) return
        val dnsBytes = packet.copyOfRange(udp.payloadOffset, end)
        processDnsQuery(dnsBytes, output) { respDns ->
            PacketParser.buildIpv6UdpResponse(ipv6.dstIp, ipv6.srcIp, udp.dstPort, udp.srcPort, respDns)
        }
    }

    private fun processDnsQuery(
        dnsBytes: ByteArray,
        output: FileOutputStream,
        wrapResponse: (ByteArray) -> ByteArray
    ) {
        val query = PacketParser.parseDnsQuery(dnsBytes, 0, dnsBytes.size) ?: return
        val app = application as OneGuardApp
        val now = System.currentTimeMillis()
        val pm = getSystemService(PowerManager::class.java)
        val screenOn = pm?.isInteractive ?: true

        val snoozed = now < app.prefs.snoozeUntilMs
        val captivePaused = app.prefs.captiveAutoPauseEnabled && app.linkWatchdog.snapshot.value.captivePortal

        val decision = if (snoozed || captivePaused) {
            BlockDecision(false, RuleSource.ALLOWED, if (captivePaused) "Captive portal auto-pause" else "Snoozed")
        } else {
            app.blocklistEngine.evaluate(query.domain)
        }

        try {
            val anomaly = app.idsEngine.inspectDns(query.domain, decision.blocked, screenOn)
            if (anomaly != null && anomaly.level == RiskLevel.CRITICAL) {
                app.alertNotifier.notifyIdsAnomaly(anomaly)
            }
        } catch (_: Throwable) {}

        val blockSvcb = !snoozed && !captivePaused &&
            app.prefs.blockHttpsSvcbBypass &&
            (query.qType == 64 || query.qType == 65) &&
            (decision.blocked || app.prefs.aggressiveAdBlock)

        if (decision.blocked || blockSvcb) {
            val respDns = PacketParser.buildBlockedDnsPayload(dnsBytes, query)
            writeTun(output, wrapResponse(respDns))
            val reason = if (!decision.blocked && blockSvcb) "Anti-bypass (HTTPS/SVCB blocked)" else decision.reason
            app.trafficLogStore.record(
                type = TrafficType.DNS,
                target = query.domain,
                queryTypeOrProto = query.qTypeLabel(),
                blocked = true,
                reason = reason,
                source = if (decision.blocked) decision.source else RuleSource.BUILTIN_ADS,
                latencyMs = 0,
                detail = "Sinkholed locally"
            )
            return
        }

        val cached = dnsCache.get(query.domain, query.qType, query.txId, now)
        if (cached != null) {
            writeTun(output, wrapResponse(cached.responseBytes))
            app.trafficLogStore.record(
                type = TrafficType.DNS,
                target = query.domain,
                queryTypeOrProto = query.qTypeLabel(),
                blocked = false,
                reason = if (cached.isStale) "Cache (refreshing)" else "Cache hit",
                source = decision.source,
                latencyMs = 0,
                detail = "LRU"
            )
            if (!cached.isStale) return
        }

        val resolvers = app.prefs.dnsResolvers
        val useDoh = app.prefs.dohEnabled
        val hedged = app.prefs.hedgedDohEnabled
        val dotFallback = app.prefs.dotFallbackEnabled
        val alreadyReplied = cached != null

        try {
            dnsWorkers.execute {
                try {
                    if (!running.get()) return@execute
                    val result = DoHClient.resolve(
                        queryBytes = dnsBytes,
                        resolvers = resolvers,
                        useDoh = useDoh,
                        hedgedRacing = hedged,
                        dotFallback = dotFallback,
                        protectSocket = { protect(it) },
                        protectDatagram = { protect(it) }
                    )
                    val upstreamBytes = result.responseBytes
                    if (upstreamBytes != null && running.get()) {
                        dnsCache.put(query.domain, query.qType, upstreamBytes, ttlSeconds = 120L)
                        if (!alreadyReplied) {
                            writeTun(output, wrapResponse(upstreamBytes))
                        }
                    }
                    if (!alreadyReplied) {
                        val okLabel = if (resolvers.size > 1) "${resolvers.size} DNS" else resolvers.first().displayName
                        app.trafficLogStore.record(
                            type = TrafficType.DNS,
                            target = query.domain,
                            queryTypeOrProto = query.qTypeLabel(),
                            blocked = false,
                            reason = if (upstreamBytes != null) okLabel else (result.error ?: "Failed"),
                            source = decision.source,
                            latencyMs = result.latencyMs,
                            detail = result.transport
                        )
                    }
                } catch (_: Throwable) {}
            }
        } catch (_: Throwable) {}
    }

    private fun handleFirewallPacket(packet: ByteArray, length: Int) {
        val app = application as OneGuardApp
        val now = System.currentTimeMillis()
        val ipv4 = PacketParser.parseIpv4(packet, length)
        if (ipv4 != null) {
            when (ipv4.protocol) {
                PacketParser.PROTO_UDP -> {
                    val udp = PacketParser.parseUdp(packet, ipv4.payloadOffset, ipv4.payloadLength) ?: return
                    if (udp.dstPort == 53) {
                        val query = PacketParser.parseDnsQuery(packet, udp.payloadOffset, udp.payloadLength)
                        val target = query?.domain ?: "${ipv4.dstIpStr}:${udp.dstPort}"
                        if (shouldLogFirewall("UDP:$target", now)) {
                            app.trafficLogStore.record(TrafficType.FIREWALL, target, "UDP/53", true, "App Firewall blocked DNS", RuleSource.CUSTOM_BLOCK, detail = "Blocked app DNS dropped")
                        }
                    } else if (shouldLogFirewall("UDP:${ipv4.dstIpStr}:${udp.dstPort}", now)) {
                        val t = "${ipv4.dstIpStr}:${udp.dstPort}"
                        app.idsEngine.inspectFirewallDrop(t, "UDP")
                        app.trafficLogStore.record(TrafficType.FIREWALL, t, "UDP", true, "App Firewall dropped packet", RuleSource.CUSTOM_BLOCK, detail = "${ipv4.totalLength} bytes")
                    }
                }
                PacketParser.PROTO_TCP -> {
                    val tcp = PacketParser.parseTcp(packet, ipv4.payloadOffset, ipv4.payloadLength) ?: return
                    val sni = if (tcp.payloadLength > 0) PacketParser.extractTlsSni(packet, tcp.payloadOffset, tcp.payloadLength) else null
                    val target = sni ?: "${ipv4.dstIpStr}:${tcp.dstPort}"
                    val proto = if (sni != null) "TLS/443" else "TCP"
                    if (shouldLogFirewall("TCP:$target", now)) {
                        if (sni == null) app.idsEngine.inspectFirewallDrop(target, "TCP")
                        app.trafficLogStore.record(TrafficType.FIREWALL, target, proto, true, "App Firewall dropped packet", RuleSource.CUSTOM_BLOCK, detail = if (sni != null) "SNI intercepted → ${ipv4.dstIpStr}" else "Port ${tcp.dstPort}")
                    }
                }
            }
            return
        }

        val ipv6 = PacketParser.parseIpv6DestinationInfo(packet, length) ?: return
        val protoName = when (ipv6.first) {
            PacketParser.PROTO_TCP -> "TCP6"
            PacketParser.PROTO_UDP -> "UDP6"
            else -> "IPv6"
        }
        val port = ipv6.third?.dstPort?.let { ":$it" } ?: ""
        val target = "[${ipv6.second}]$port"
        if (shouldLogFirewall(target, now)) {
            app.trafficLogStore.record(TrafficType.FIREWALL, target, protoName, true, "App Firewall dropped IPv6", RuleSource.CUSTOM_BLOCK, detail = "Dropped locally")
        }
    }

    private fun shouldLogFirewall(key: String, nowMs: Long): Boolean {
        synchronized(recentFirewallLogs) {
            if (recentFirewallLogs.size > 300) {
                recentFirewallLogs.entries.removeAll { nowMs - it.value > 10_000L }
            }
            val last = recentFirewallLogs[key] ?: 0L
            if (nowMs - last < 1500L) return false
            recentFirewallLogs[key] = nowMs
            return true
        }
    }

    private fun writeTun(output: FileOutputStream, data: ByteArray) {
        synchronized(writeLock) {
            try { output.write(data) } catch (_: Throwable) {}
        }
    }

    private fun stopTunnelOnly() {
        running.set(false)
        activeSessionFlag?.set(false)
        activeSessionFlag = null
        lastNotifDualLink = null
        try { linkWatchJob?.cancel() } catch (_: Throwable) {}
        linkWatchJob = null
        try { vpnInterface?.close() } catch (_: Throwable) {}
        vpnInterface = null
        try { readerThread?.interrupt() } catch (_: Throwable) {}
        readerThread = null
    }

    private fun stopShield() {
        stopTunnelOnly()
        val app = application as? OneGuardApp
        _status.value = VpnRuntimeStatus(
            running = false,
            mode = app?.prefs?.vpnMode ?: VpnMode.DNS_SHIELD,
            activeResolver = app?.prefs?.dnsResolver ?: com.oneguard.netsec.data.DnsResolver.CLOUDFLARE_SEC,
            dohEnabled = app?.prefs?.dohEnabled ?: true,
            blockedAppsCount = app?.prefs?.blockedPackages?.size ?: 0
        )
    }

    override fun onCreate() {
        super.onCreate()
        ServiceBlackBox.log(this, "SVC_ONCREATE")
    }

    override fun onRevoke() {
        ServiceBlackBox.log(this, "SVC_REVOKE")
        stopShield()
        stopForegroundSafe()
        super.onRevoke()
    }

    override fun onDestroy() {
        ServiceBlackBox.log(this, "SVC_DESTROY")
        stopShield()
        stopForegroundSafe()
        try { dnsWorkers.shutdownNow() } catch (_: Throwable) {}
        try { serviceScope.cancel() } catch (_: Throwable) {}
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "com.oneguard.netsec.action.START"
        const val ACTION_STOP = "com.oneguard.netsec.action.STOP"
        const val ACTION_RELOAD = "com.oneguard.netsec.action.RELOAD"
        const val ACTION_REFRESH_NOTIF = "com.oneguard.netsec.action.REFRESH_NOTIF"

        private const val NOTIF_ID = 1001
        private const val VPN_CLIENT_IP = "10.111.222.1"
        private const val VPN_DNS_IP = "10.111.222.2"
        private const val VPN_CLIENT_IP6 = "fd00:111:222::1"
        private const val VPN_DNS_IP6 = "fd00:111:222::2"

        private val _status = MutableStateFlow(VpnRuntimeStatus())
        val status: StateFlow<VpnRuntimeStatus> = _status.asStateFlow()

        fun reportUiEvent(context: Context, event: String, visibleError: String? = null) {
            ServiceBlackBox.log(context, event)
            if (visibleError != null) {
                _status.value = _status.value.copy(running = false, lastError = visibleError)
            }
        }

        fun start(context: Context) {
            val intent = Intent(context, GuardVpnService::class.java).apply { action = ACTION_START }
            try {
                ServiceBlackBox.log(context, "UI_START_FGS api=${Build.VERSION.SDK_INT}")
                _status.value = _status.value.copy(lastError = "Starting shield…")
                val cn = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    try {
                        context.startForegroundService(intent)
                    } catch (fgsErr: Throwable) {
                        ServiceBlackBox.log(context, "UI_FGS_ERR ${fgsErr.javaClass.simpleName}: ${fgsErr.message}")
                        context.startService(intent)
                    }
                } else {
                    context.startService(intent)
                }
                ServiceBlackBox.log(context, "UI_START_RET cn=${cn?.shortClassName ?: "NULL"}")
                if (cn == null) {
                    _status.value = _status.value.copy(
                        running = false,
                        lastError = "Android returned null starting GuardVpnService. Tap Diagnostics Log below."
                    )
                }
            } catch (t: Throwable) {
                val msg = "Unable to start VPN service: ${t.javaClass.simpleName}: ${t.message}"
                ServiceBlackBox.log(context, "UI_START_FAIL $msg")
                _status.value = _status.value.copy(
                    running = false,
                    lastError = msg
                )
            }
        }

        fun reload(context: Context) {
            if (_status.value.running) {
                try {
                    val intent = Intent(context, GuardVpnService::class.java).apply { action = ACTION_RELOAD }
                    context.startForegroundService(intent)
                } catch (_: Throwable) {}
            }
        }

        fun refreshStatusNotification(context: Context) {
            if (_status.value.running) {
                try {
                    val intent = Intent(context, GuardVpnService::class.java).apply { action = ACTION_REFRESH_NOTIF }
                    context.startService(intent)
                } catch (_: Throwable) {}
            }
        }

        fun stop(context: Context) {
            try {
                val intent = Intent(context, GuardVpnService::class.java).apply { action = ACTION_STOP }
                context.startService(intent)
            } catch (_: Throwable) {
                _status.value = _status.value.copy(running = false)
            }
        }
    }
}
