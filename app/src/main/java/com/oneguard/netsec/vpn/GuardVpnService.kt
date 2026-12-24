package com.oneguard.netsec.vpn

import android.app.Notification
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import androidx.core.app.NotificationCompat
import com.oneguard.netsec.MainActivity
import com.oneguard.netsec.OneGuardApp
import com.oneguard.netsec.R
import com.oneguard.netsec.data.RuleSource
import com.oneguard.netsec.data.TrafficType
import com.oneguard.netsec.data.VpnMode
import com.oneguard.netsec.data.VpnRuntimeStatus
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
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
    private var readerThread: Thread? = null
    private val dnsWorkers = Executors.newFixedThreadPool(14)
    private val writeLock = Any()
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private val recentFirewallLogs = HashMap<String, Long>()

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopShield()
                stopSelf()
                return START_NOT_STICKY
            }

            ACTION_RELOAD, ACTION_START, null -> {
                startForegroundSafe()
                startShield()
                return START_STICKY
            }
        }
        return START_NOT_STICKY
    }

    private fun startForegroundSafe() {
        val notification = buildNotification()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIF_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIF_ID, notification)
        }
    }

    private fun buildNotification(): Notification {
        val app = application as OneGuardApp
        val mode = app.prefs.vpnMode
        val resolver = app.prefs.dnsResolver
        val blockedCount = app.prefs.blockedPackages.size

        val openIntent = Intent(this, MainActivity::class.java)
        val openPending = PendingIntent.getActivity(
            this,
            0,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val stopIntent = Intent(this, GuardVpnService::class.java).apply { action = ACTION_STOP }
        val stopPending = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val text = when (mode) {
            VpnMode.DNS_SHIELD -> {
                val enc = if (app.prefs.dohEnabled) "DoH" else "UDP"
                val agg = if (app.prefs.aggressiveAdBlock) " · Aggressive" else ""
                "DNS Shield · ${resolver.displayName} ($enc)$agg"
            }
            VpnMode.APP_FIREWALL -> {
                "App Firewall · Blocking $blockedCount app(s)"
            }
        }

        return NotificationCompat.Builder(this, OneGuardApp.CHANNEL_VPN)
            .setSmallIcon(R.drawable.ic_shield_stat)
            .setContentTitle("OneGuard Protection Active")
            .setContentText(text)
            .setOngoing(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setContentIntent(openPending)
            .addAction(0, "Stop", stopPending)
            .build()
    }

    private fun startShield() {
        stopTunnelOnly()
        val app = application as OneGuardApp
        app.syncBlocklistFromPrefs()

        // Autonomous background blocklist sync when enabled & older than 24h
        if (app.prefs.autoUpdateBlocklist &&
            app.blocklistEngine.shouldAutoRefresh(app.prefs.communityUpdatedAt)
        ) {
            serviceScope.launch {
                app.blocklistEngine.refreshCommunityList().onSuccess { count ->
                    app.prefs.communityUpdatedAt = System.currentTimeMillis()
                    app.prefs.communityDomainCount = count
                }
            }
        }

        val mode = app.prefs.vpnMode
        val resolver = app.prefs.dnsResolver
        val doh = app.prefs.dohEnabled
        val blockedPkgs = app.prefs.blockedPackages.filter { it != packageName }

        try {
            val builder = Builder()
                .setSession("OneGuard ${mode.label}")
                .setMtu(1500)
                .addAddress(VPN_CLIENT_IP, 32)
                .setBlocking(true)

            when (mode) {
                VpnMode.DNS_SHIELD -> {
                    // Intercept ONLY virtual IPv4 + IPv6 DNS server IPs so regular traffic stays native speed
                    builder.addDnsServer(VPN_DNS_IP)
                    builder.addRoute(VPN_DNS_IP, 32)
                    builder.addAddress(VPN_CLIENT_IP6, 128)
                    builder.addDnsServer(VPN_DNS_IP6)
                    builder.addRoute(VPN_DNS_IP6, 128)
                    try {
                        builder.addDisallowedApplication(packageName)
                    } catch (_: PackageManager.NameNotFoundException) {}
                }

                VpnMode.APP_FIREWALL -> {
                    if (blockedPkgs.isEmpty()) {
                        _status.value = VpnRuntimeStatus(
                            running = false,
                            mode = mode,
                            activeResolver = resolver,
                            dohEnabled = doh,
                            blockedAppsCount = 0,
                            lastError = "Select at least 1 app in Firewall → Apps to block first."
                        )
                        stopSelf()
                        return
                    }
                    var addedAny = false
                    blockedPkgs.forEach { pkg ->
                        try {
                            builder.addAllowedApplication(pkg)
                            addedAny = true
                        } catch (_: PackageManager.NameNotFoundException) {}
                    }
                    if (!addedAny) {
                        _status.value = VpnRuntimeStatus(
                            running = false,
                            mode = mode,
                            activeResolver = resolver,
                            dohEnabled = doh,
                            blockedAppsCount = 0,
                            lastError = "None of the selected apps are currently installed."
                        )
                        stopSelf()
                        return
                    }
                    builder.addRoute("0.0.0.0", 0)
                    builder.addAddress(VPN_CLIENT_IP6, 128)
                    builder.addRoute("::", 0)
                    builder.addDnsServer(VPN_DNS_IP)
                    builder.addDnsServer(VPN_DNS_IP6)
                }
            }

            val pfd = builder.establish()
            if (pfd == null) {
                _status.value = VpnRuntimeStatus(
                    running = false,
                    mode = mode,
                    activeResolver = resolver,
                    dohEnabled = doh,
                    blockedAppsCount = blockedPkgs.size,
                    lastError = "VPN permission was not granted"
                )
                stopSelf()
                return
            }

            vpnInterface = pfd
            running.set(true)
            _status.value = VpnRuntimeStatus(
                running = true,
                mode = mode,
                activeResolver = resolver,
                dohEnabled = doh,
                blockedAppsCount = blockedPkgs.size,
                startedAtMs = System.currentTimeMillis(),
                lastError = null
            )

            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as android.app.NotificationManager
            nm.notify(NOTIF_ID, buildNotification())

            readerThread = Thread({
                runPacketLoop(pfd, mode)
            }, "OneGuard-TUN-Loop").apply {
                isDaemon = true
                start()
            }
        } catch (e: Exception) {
            _status.value = VpnRuntimeStatus(
                running = false,
                mode = mode,
                activeResolver = resolver,
                dohEnabled = doh,
                blockedAppsCount = blockedPkgs.size,
                lastError = e.message ?: "Failed to start VPN shield"
            )
            stopSelf()
        }
    }

    private fun runPacketLoop(pfd: ParcelFileDescriptor, mode: VpnMode) {
        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        val buffer = ByteArray(32767)

        while (running.get()) {
            val readLen = try {
                input.read(buffer)
            } catch (_: Exception) {
                break
            }
            if (readLen <= 0) continue

            val packetCopy = buffer.copyOfRange(0, readLen)
            when (mode) {
                VpnMode.DNS_SHIELD -> handleDnsShieldPacket(packetCopy, readLen, output)
                VpnMode.APP_FIREWALL -> handleFirewallPacket(packetCopy, readLen)
            }
        }
    }

    private fun handleDnsShieldPacket(packet: ByteArray, length: Int, output: FileOutputStream) {
        val ipv4 = PacketParser.parseIpv4(packet, length)
        if (ipv4 != null) {
            if (ipv4.protocol != PacketParser.PROTO_UDP) return
            val udp = PacketParser.parseUdp(packet, ipv4.payloadOffset, ipv4.payloadLength) ?: return
            if (udp.dstPort != 53) return
            val dnsBytes = packet.copyOfRange(udp.payloadOffset, udp.payloadOffset + udp.payloadLength)
            processDnsQuery(dnsBytes, output) { respDns ->
                PacketParser.buildIpv4UdpResponse(
                    srcIp = ipv4.dstIp,
                    dstIp = ipv4.srcIp,
                    srcPort = udp.dstPort,
                    dstPort = udp.srcPort,
                    payload = respDns
                )
            }
            return
        }

        // Handle IPv6 DNS queries so IPv6-capable networks (Jio/Airtel 5G & dual-stack Wi-Fi) never bypass OneGuard!
        val ipv6 = PacketParser.parseIpv6(packet, length) ?: return
        if (ipv6.nextHeader != PacketParser.PROTO_UDP) return
        val udp = PacketParser.parseUdp(packet, ipv6.payloadOffset, ipv6.payloadLength) ?: return
        if (udp.dstPort != 53) return
        val dnsBytes = packet.copyOfRange(udp.payloadOffset, udp.payloadOffset + udp.payloadLength)
        processDnsQuery(dnsBytes, output) { respDns ->
            PacketParser.buildIpv6UdpResponse(
                srcIp = ipv6.dstIp,
                dstIp = ipv6.srcIp,
                srcPort = udp.dstPort,
                dstPort = udp.srcPort,
                payload = respDns
            )
        }
    }

    private val dnsCache = DnsCache(maxEntries = 300)

    private fun processDnsQuery(
        dnsBytes: ByteArray,
        output: FileOutputStream,
        wrapResponse: (ByteArray) -> ByteArray
    ) {
        val query = PacketParser.parseDnsQuery(dnsBytes, 0, dnsBytes.size) ?: return
        val app = application as OneGuardApp
        val now = System.currentTimeMillis()
        val pm = getSystemService(android.os.PowerManager::class.java)
        val screenOn = pm?.isInteractive ?: true

        // Check temporary snooze or captive portal auto-pause
        val snoozed = now < app.prefs.snoozeUntilMs
        val captivePaused = app.prefs.captiveAutoPauseEnabled && app.linkWatchdog.snapshot.value.captivePortal

        val decision = if (snoozed || captivePaused) {
            com.oneguard.netsec.data.BlockDecision(
                false,
                RuleSource.ALLOWED,
                if (captivePaused) "Captive portal auto-pause" else "Snoozed"
            )
        } else {
            app.blocklistEngine.evaluate(query.domain)
        }

        // IDS anomaly inspection (bursts, screen-off beacons, DGA domains)
        val anomaly = app.idsEngine.inspectDns(query.domain, decision.blocked, screenOn)
        if (anomaly != null && anomaly.level == com.oneguard.netsec.data.RiskLevel.CRITICAL) {
            app.alertNotifier.notifyIdsAnomaly(anomaly)
        }

        val blockSvcb = !snoozed && !captivePaused &&
            app.prefs.blockHttpsSvcbBypass &&
            (query.qType == 64 || query.qType == 65) &&
            (decision.blocked || app.prefs.aggressiveAdBlock)

        if (decision.blocked || blockSvcb) {
            val respDns = PacketParser.buildBlockedDnsPayload(dnsBytes, query)
            writeTun(output, wrapResponse(respDns))
            val reason = if (!decision.blocked && blockSvcb) {
                "Anti-bypass (HTTPS/SVCB blocked)"
            } else decision.reason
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

        // Fast LRU DNS Cache hit (0ms repeat browsing!)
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

        val resolver = app.prefs.dnsResolver
        val useDoh = app.prefs.dohEnabled
        val hedged = app.prefs.hedgedDohEnabled
        val dotFallback = app.prefs.dotFallbackEnabled
        val alreadyReplied = cached != null

        dnsWorkers.execute {
            if (!running.get()) return@execute
            val result = DoHClient.resolve(
                queryBytes = dnsBytes,
                resolver = resolver,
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
                app.trafficLogStore.record(
                    type = TrafficType.DNS,
                    target = query.domain,
                    queryTypeOrProto = query.qTypeLabel(),
                    blocked = false,
                    reason = if (upstreamBytes != null) resolver.displayName else (result.error ?: "Failed"),
                    source = decision.source,
                    latencyMs = result.latencyMs,
                    detail = result.transport
                )
            }
        }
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
                            app.trafficLogStore.record(
                                type = TrafficType.FIREWALL,
                                target = target,
                                queryTypeOrProto = "UDP/53",
                                blocked = true,
                                reason = "App Firewall blocked DNS",
                                source = RuleSource.CUSTOM_BLOCK,
                                detail = "Blocked app DNS dropped"
                            )
                        }
                    } else if (shouldLogFirewall("UDP:${ipv4.dstIpStr}:${udp.dstPort}", now)) {
                        val t = "${ipv4.dstIpStr}:${udp.dstPort}"
                        app.idsEngine.inspectFirewallDrop(t, "UDP")
                        app.trafficLogStore.record(
                            type = TrafficType.FIREWALL,
                            target = t,
                            queryTypeOrProto = "UDP",
                            blocked = true,
                            reason = "App Firewall dropped packet",
                            source = RuleSource.CUSTOM_BLOCK,
                            detail = "${ipv4.totalLength} bytes"
                        )
                    }
                }

                PacketParser.PROTO_TCP -> {
                    val tcp = PacketParser.parseTcp(packet, ipv4.payloadOffset, ipv4.payloadLength) ?: return
                    val sni = if (tcp.payloadLength > 0) {
                        PacketParser.extractTlsSni(packet, tcp.payloadOffset, tcp.payloadLength)
                    } else null
                    val target = sni ?: "${ipv4.dstIpStr}:${tcp.dstPort}"
                    val proto = if (sni != null) "TLS/443" else "TCP"
                    if (shouldLogFirewall("TCP:$target", now)) {
                        if (sni == null) app.idsEngine.inspectFirewallDrop(target, "TCP")
                        app.trafficLogStore.record(
                            type = TrafficType.FIREWALL,
                            target = target,
                            queryTypeOrProto = proto,
                            blocked = true,
                            reason = "App Firewall dropped packet",
                            source = RuleSource.CUSTOM_BLOCK,
                            detail = if (sni != null) "SNI intercepted → ${ipv4.dstIpStr}" else "Port ${tcp.dstPort}"
                        )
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
            app.trafficLogStore.record(
                type = TrafficType.FIREWALL,
                target = target,
                queryTypeOrProto = protoName,
                blocked = true,
                reason = "App Firewall dropped IPv6",
                source = RuleSource.CUSTOM_BLOCK,
                detail = "Dropped locally"
            )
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
            try {
                output.write(data)
            } catch (_: Exception) {
                // Interface closed during stop/reload
            }
        }
    }

    private fun stopTunnelOnly() {
        running.set(false)
        try {
            vpnInterface?.close()
        } catch (_: Exception) {}
        vpnInterface = null
        readerThread?.interrupt()
        readerThread = null
    }

    private fun stopShield() {
        stopTunnelOnly()
        val app = application as OneGuardApp
        _status.value = VpnRuntimeStatus(
            running = false,
            mode = app.prefs.vpnMode,
            activeResolver = app.prefs.dnsResolver,
            dohEnabled = app.prefs.dohEnabled,
            blockedAppsCount = app.prefs.blockedPackages.size
        )
    }

    override fun onRevoke() {
        stopShield()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopShield()
        dnsWorkers.shutdownNow()
        serviceScope.cancel()
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "com.oneguard.netsec.action.START"
        const val ACTION_STOP = "com.oneguard.netsec.action.STOP"
        const val ACTION_RELOAD = "com.oneguard.netsec.action.RELOAD"

        private const val NOTIF_ID = 1001
        private const val VPN_CLIENT_IP = "10.111.222.1"
        private const val VPN_DNS_IP = "10.111.222.2"
        private const val VPN_CLIENT_IP6 = "fd00:111:222::1"
        private const val VPN_DNS_IP6 = "fd00:111:222::2"

        private val _status = MutableStateFlow(VpnRuntimeStatus())
        val status: StateFlow<VpnRuntimeStatus> = _status.asStateFlow()

        fun start(context: Context) {
            val intent = Intent(context, GuardVpnService::class.java).apply { action = ACTION_START }
            context.startForegroundService(intent)
        }

        fun reload(context: Context) {
            if (_status.value.running) {
                val intent = Intent(context, GuardVpnService::class.java).apply { action = ACTION_RELOAD }
                context.startForegroundService(intent)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, GuardVpnService::class.java).apply { action = ACTION_STOP }
            context.startService(intent)
        }
    }
}
