package com.oneguard.netsec.security

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import com.oneguard.netsec.data.LinkHealthSnapshot
import com.oneguard.netsec.data.LinkOutageEvent
import com.oneguard.netsec.data.RiskLevel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.net.Inet4Address
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Monitors Wi-Fi + Cellular availability simultaneously for:
 * - Captive portal detection & auto-pause signal
 * - Dead-Wi-Fi ("connected, no internet") detection & outage history
 * - Dual-link availability indicator for Wi-Fi + Cellular turbo downloads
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
                    wifiNetwork = network
                    refresh()
                }
                override fun onLost(network: Network) {
                    if (wifiNetwork == network) wifiNetwork = null
                    recordOutage("Wi-Fi", "Wi-Fi disconnected or dropped", RiskLevel.WARNING)
                    refresh()
                }
                override fun onCapabilitiesChanged(network: Network, nc: NetworkCapabilities) {
                    wifiNetwork = network
                    refresh()
                }
            }
            manager.requestNetwork(
                NetworkRequest.Builder().addTransportType(NetworkCapabilities.TRANSPORT_WIFI).build(),
                wCb
            )
            wifiCb = wCb
        } catch (_: Exception) {}

        try {
            val cCb = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    cellularNetwork = network
                    refresh()
                }
                override fun onLost(network: Network) {
                    if (cellularNetwork == network) cellularNetwork = null
                    refresh()
                }
            }
            manager.requestNetwork(
                NetworkRequest.Builder()
                    .addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .build(),
                cCb
            )
            cellCb = cCb
        } catch (_: Exception) {}

        refresh()
    }

    fun getWifiNetwork(): Network? = wifiNetwork
    fun getCellularNetwork(): Network? = cellularNetwork

    fun refresh(measureGateway: Boolean = false): LinkHealthSnapshot {
        val manager = cm ?: return _snapshot.value
        val active = manager.activeNetwork
        val caps = active?.let { manager.getNetworkCapabilities(it) }
        val isWifi = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
        val isCell = caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true
        val validated = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
        val captive = caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL) == true
        val wifiReady = wifiNetwork != null || isWifi
        val cellReady = cellularNetwork != null || isCell

        var gwRtt: Double? = null
        if (measureGateway && isWifi && active != null) {
            val gw = manager.getLinkProperties(active)?.routes
                ?.firstOrNull { it.isDefaultRoute && it.gateway is Inet4Address }
                ?.gateway?.hostAddress
            if (!gw.isNullOrBlank()) {
                val start = System.nanoTime()
                gwRtt = try {
                    Socket().use { s -> s.connect(InetSocketAddress(gw, 80), 400) }
                    (System.nanoTime() - start) / 1_000_000.0
                } catch (_: Exception) {
                    null
                }
            }
        }

        val (statusText, statusLevel) = when {
            active == null -> "Offline — no active network" to RiskLevel.CRITICAL
            captive -> "Captive portal login needed — DNS auto-pause ready" to RiskLevel.WARNING
            !validated && isWifi -> "Dead Wi-Fi? Connected without validated internet" to RiskLevel.CRITICAL
            wifiReady && cellReady -> "Dual-Link Ready (Wi-Fi + Cellular both up!)" to RiskLevel.SAFE
            validated -> "Healthy · Validated" to RiskLevel.SAFE
            else -> "Connecting…" to RiskLevel.INFO
        }

        if (!validated && isWifi && !captive) {
            recordOutage("Wi-Fi", "Connected without internet validation", RiskLevel.CRITICAL)
        }

        val transport = when {
            isWifi && cellReady -> "Wi-Fi (+ 5G/4G standby)"
            isWifi -> "Wi-Fi"
            isCell -> "Cellular (5G/4G)"
            active != null -> "Other"
            else -> "None"
        }

        val snap = synchronized(lock) {
            LinkHealthSnapshot(
                connected = active != null,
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
