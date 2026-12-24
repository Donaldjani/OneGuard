package com.oneguard.netsec.security

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import com.oneguard.netsec.data.LinkHealthSnapshot
import com.oneguard.netsec.data.LinkOutageEvent
import com.oneguard.netsec.data.RiskLevel
import com.oneguard.netsec.util.ServiceBlackBox
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.net.Inet4Address
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Monitors PHYSICAL Wi-Fi + Cellular networks simultaneously using NET_CAPABILITY_NOT_VPN so
 * Dual-Link bonding always targets the real wlan0 & rmnet_data* radios — never a virtual VPN tunnel.
 * Also supports waking up a sleeping 5G/4G radio on demand while Wi-Fi is connected.
 */
class LinkHealthWatchdog(private val context: Context) {

    private val cm = context.getSystemService(ConnectivityManager::class.java)
    private val outages = ArrayDeque<LinkOutageEvent>()
    private val lock = Any()

    private val _snapshot = MutableStateFlow(LinkHealthSnapshot())
    val snapshot: StateFlow<LinkHealthSnapshot> = _snapshot.asStateFlow()

    @Volatile private var wifiNetwork: Network? = null
    @Volatile private var cellularNetwork: Network? = null
    private var wifiCb: ConnectivityManager.NetworkCallback? = null
    private var cellCb: ConnectivityManager.NetworkCallback? = null

    fun start() {
        val manager = cm ?: return
        stop()
        try {
            val wCb = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    if (isPhysicalTransport(manager, network, NetworkCapabilities.TRANSPORT_WIFI)) {
                        wifiNetwork = network
                        ServiceBlackBox.log(context, "LINK_WIFI_UP ${ifaceName(manager, network)}")
                    }
                    refresh()
                }
                override fun onLost(network: Network) {
                    if (wifiNetwork == network) wifiNetwork = null
                    recordOutage("Wi-Fi", "Wi-Fi disconnected or dropped", RiskLevel.WARNING)
                    ServiceBlackBox.log(context, "LINK_WIFI_LOST")
                    refresh()
                }
                override fun onCapabilitiesChanged(network: Network, nc: NetworkCapabilities) {
                    if (!nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) return
                    if (nc.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                        wifiNetwork = network
                    }
                    refresh()
                }
            }
            manager.requestNetwork(
                NetworkRequest.Builder()
                    .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build(),
                wCb
            )
            wifiCb = wCb
        } catch (t: Throwable) {
            ServiceBlackBox.log(context, "LINK_WIFI_REQ_ERR ${t.javaClass.simpleName}: ${t.message}")
        }

        requestCellular(manager)
        refresh()
    }

    private fun requestCellular(manager: ConnectivityManager) {
        try {
            cellCb?.let { try { manager.unregisterNetworkCallback(it) } catch (_: Throwable) {} }
            val cCb = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    if (isPhysicalTransport(manager, network, NetworkCapabilities.TRANSPORT_CELLULAR)) {
                        cellularNetwork = network
                        ServiceBlackBox.log(context, "LINK_CELL_UP ${ifaceName(manager, network)}")
                    }
                    refresh()
                }
                override fun onLost(network: Network) {
                    if (cellularNetwork == network) cellularNetwork = null
                    ServiceBlackBox.log(context, "LINK_CELL_LOST")
                    refresh()
                }
                override fun onCapabilitiesChanged(network: Network, nc: NetworkCapabilities) {
                    if (!nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) return
                    if (nc.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) {
                        cellularNetwork = network
                    }
                    refresh()
                }
            }
            manager.requestNetwork(
                NetworkRequest.Builder()
                    .addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build(),
                cCb
            )
            cellCb = cCb
        } catch (t: Throwable) {
            ServiceBlackBox.log(context, "LINK_CELL_REQ_ERR ${t.javaClass.simpleName}: ${t.message}")
        }
    }

    private fun isPhysicalTransport(manager: ConnectivityManager, network: Network, transport: Int): Boolean {
        return try {
            val nc = manager.getNetworkCapabilities(network) ?: return false
            nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) && nc.hasTransport(transport)
        } catch (_: Throwable) {
            false
        }
    }

    @Suppress("DEPRECATION")
    private fun scanPhysicalNetwork(manager: ConnectivityManager, transport: Int): Network? {
        return try {
            manager.allNetworks.firstOrNull { net ->
                val nc = manager.getNetworkCapabilities(net) ?: return@firstOrNull false
                nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
                    nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                    nc.hasTransport(transport)
            }
        } catch (_: Throwable) {
            null
        }
    }

    private fun ifaceName(manager: ConnectivityManager, network: Network?): String {
        if (network == null) return ""
        return try {
            manager.getLinkProperties(network)?.interfaceName.orEmpty()
        } catch (_: Throwable) {
            ""
        }
    }

    fun getWifiNetwork(): Network? {
        val manager = cm ?: return wifiNetwork
        val cur = wifiNetwork
        if (cur != null && isPhysicalTransport(manager, cur, NetworkCapabilities.TRANSPORT_WIFI)) return cur
        return scanPhysicalNetwork(manager, NetworkCapabilities.TRANSPORT_WIFI)?.also { wifiNetwork = it }
    }

    fun getCellularNetwork(): Network? {
        val manager = cm ?: return cellularNetwork
        val cur = cellularNetwork
        if (cur != null && isPhysicalTransport(manager, cur, NetworkCapabilities.TRANSPORT_CELLULAR)) return cur
        return scanPhysicalNetwork(manager, NetworkCapabilities.TRANSPORT_CELLULAR)?.also { cellularNetwork = it }
    }

    /**
     * Actively wakes up a sleeping 5G/4G radio on OnePlus 11 while Wi-Fi is connected and waits
     * briefly for both physical Network handles to become usable before Dual-Link tests/downloads.
     */
    suspend fun awaitDualLinks(timeoutMs: Long = 2600L): Pair<Network?, Network?> {
        val manager = cm ?: return null to null
        var w = getWifiNetwork()
        var c = getCellularNetwork()
        if (w != null && c != null) return w to c

        ServiceBlackBox.log(context, "LINK_WAKE_START wifi=${w != null} cell=${c != null}")
        if (c == null) requestCellular(manager)
        if (w == null && wifiCb == null) start()

        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            w = getWifiNetwork()
            c = getCellularNetwork()
            if (w != null && c != null) break
            delay(150L)
        }
        refresh()
        ServiceBlackBox.log(
            context,
            "LINK_WAKE_DONE wifi=${ifaceName(manager, w).ifBlank { "none" }} cell=${ifaceName(manager, c).ifBlank { "none" }}"
        )
        return w to c
    }

    fun refresh(measureGateway: Boolean = false): LinkHealthSnapshot {
        val manager = cm ?: return _snapshot.value
        val active = try { manager.activeNetwork } catch (_: Throwable) { null }
        val activeCaps = try { active?.let { manager.getNetworkCapabilities(it) } } catch (_: Throwable) { null }

        val wNet = getWifiNetwork()
        val cNet = getCellularNetwork()
        val wCaps = try { wNet?.let { manager.getNetworkCapabilities(it) } } catch (_: Throwable) { null }
        val cCaps = try { cNet?.let { manager.getNetworkCapabilities(it) } } catch (_: Throwable) { null }

        val isWifiActive = activeCaps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
        val isCellActive = activeCaps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true
        val validated = activeCaps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true ||
            wCaps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true ||
            cCaps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
        val captive = activeCaps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL) == true ||
            wCaps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL) == true

        val wifiReady = wNet != null
        val cellReady = cNet != null
        val wifiIface = ifaceName(manager, wNet)
        val cellIface = ifaceName(manager, cNet)
        val wifiDownMbps = ((wCaps?.linkDownstreamBandwidthKbps ?: 0) / 1000).coerceAtLeast(0)
        val cellDownMbps = ((cCaps?.linkDownstreamBandwidthKbps ?: 0) / 1000).coerceAtLeast(0)

        val cellNote = when {
            cellReady && cellIface.isNotBlank() -> "5G/4G live on $cellIface (~${cellDownMbps} Mbps est.)"
            cellReady -> "5G/4G radio live & ready"
            wifiReady -> "Mobile Data is off or sleeping — turn ON Mobile Data to bond Wi-Fi + 5G/4G"
            else -> "No cellular data network detected"
        }

        var gwRtt: Double? = null
        if (measureGateway && wNet != null) {
            val gw = try {
                manager.getLinkProperties(wNet)?.routes
                    ?.firstOrNull { it.isDefaultRoute && it.gateway is Inet4Address }
                    ?.gateway?.hostAddress
            } catch (_: Throwable) { null }
            if (!gw.isNullOrBlank()) {
                val start = System.nanoTime()
                gwRtt = try {
                    Socket().use { s ->
                        try { wNet.bindSocket(s) } catch (_: Throwable) {}
                        s.connect(InetSocketAddress(gw, 80), 400)
                    }
                    (System.nanoTime() - start) / 1_000_000.0
                } catch (_: Exception) {
                    null
                }
            }
        }

        val (statusText, statusLevel) = when {
            !wifiReady && !cellReady && active == null -> "Offline — no active network" to RiskLevel.CRITICAL
            captive -> "Captive portal login needed — DNS auto-pause ready" to RiskLevel.WARNING
            !validated && isWifiActive && !cellReady -> "Dead Wi-Fi? Connected without validated internet" to RiskLevel.CRITICAL
            wifiReady && cellReady -> "Dual-Link Active ($wifiIface + $cellIface)" to RiskLevel.SAFE
            validated -> "Healthy · Validated" to RiskLevel.SAFE
            else -> "Connecting…" to RiskLevel.INFO
        }

        if (!validated && isWifiActive && !captive && !cellReady) {
            recordOutage("Wi-Fi", "Connected without internet validation", RiskLevel.CRITICAL)
        }

        val transport = when {
            wifiReady && cellReady -> "Wi-Fi + 5G/4G ($wifiIface + $cellIface)"
            wifiReady -> "Wi-Fi ($wifiIface)"
            cellReady -> "Cellular ($cellIface)"
            isWifiActive -> "Wi-Fi"
            isCellActive -> "Cellular (5G/4G)"
            active != null -> "VPN / Other"
            else -> "None"
        }

        val snap = synchronized(lock) {
            LinkHealthSnapshot(
                connected = active != null || wifiReady || cellReady,
                activeTransport = transport,
                validated = validated,
                captivePortal = captive,
                wifiAvailable = wifiReady,
                cellularAvailable = cellReady,
                dualLinkReady = wifiReady && cellReady,
                gatewayRttMs = gwRtt,
                statusText = statusText,
                statusLevel = statusLevel,
                captiveAutoPaused = captive,
                wifiInterface = wifiIface,
                wifiDownMbps = wifiDownMbps,
                cellularInterface = cellIface,
                cellularDownMbps = cellDownMbps,
                cellularNote = cellNote,
                outages = outages.toList()
            )
        }
        _snapshot.value = snap
        return snap
    }

    private fun recordOutage(networkLabel: String, reason: String, level: RiskLevel) {
        val now = System.currentTimeMillis()
        synchronized(lock) {
            val prev = outages.firstOrNull()
            if (prev != null && prev.reason == reason && now - prev.timestampMs < 30_000L) return
            outages.addFirst(LinkOutageEvent(now, networkLabel, reason, level))
            while (outages.size > 15) outages.removeLast()
        }
    }

    fun stop() {
        val manager = cm ?: return
        wifiCb?.let { try { manager.unregisterNetworkCallback(it) } catch (_: Exception) {} }
        cellCb?.let { try { manager.unregisterNetworkCallback(it) } catch (_: Exception) {} }
        wifiCb = null
        cellCb = null
    }
}
