package com.oneguard.netsec.security

import android.content.Context
import android.net.ConnectivityManager
import android.net.wifi.WifiManager
import com.oneguard.netsec.data.GuardPreferences
import com.oneguard.netsec.data.LanDevice
import com.oneguard.netsec.data.OpenPortResult
import com.oneguard.netsec.data.RiskLevel
import com.oneguard.netsec.util.NetUtils
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap

class LanScanner(
    private val context: Context,
    private val prefs: GuardPreferences
) {

    data class PortDef(val port: Int, val service: String, val risk: RiskLevel, val advice: String)

    data class SubnetContext(
        val deviceIp: String,
        val prefixLength: Int,
        val gatewayIp: String?
    )

    fun getSubnetContext(): SubnetContext? {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val net = cm.activeNetwork ?: return null
        val lp = cm.getLinkProperties(net) ?: return null
        val ipv4 = lp.linkAddresses.firstOrNull { it.address is Inet4Address } ?: return null
        val ip = ipv4.address.hostAddress ?: return null
        val gw = lp.routes.firstOrNull { it.isDefaultRoute && it.gateway is Inet4Address }
            ?.gateway?.hostAddress
        return SubnetContext(ip, ipv4.prefixLength, gw)
    }

    suspend fun discoverDevices(
        onProgress: (Float, Int) -> Unit = { _, _ -> }
    ): List<LanDevice> = withContext(Dispatchers.IO) {
        val ctx = getSubnetContext() ?: return@withContext emptyList()
        val targets = NetUtils.subnetHostIps(ctx.deviceIp, ctx.prefixLength)
        if (targets.isEmpty()) return@withContext emptyList()

        val savedDevices = prefs.getSavedLanDevices()
        val ssdpHints = ConcurrentHashMap<String, String>()

        // Run SSDP/UPnP multicast discovery concurrently to uncover smart TVs/routers/printers
        coroutineScope {
            val ssdpJob = async(Dispatchers.IO) {
                runSsdpDiscovery(ssdpHints)
            }

            val sem = Semaphore(42)
            val discovered = ConcurrentHashMap<String, LanDevice>()
            var completed = 0
            val lock = Any()

            val jobs = targets.map { ip ->
                async(Dispatchers.IO) {
                    sem.withPermit {
                        val isSelf = ip == ctx.deviceIp
                        val isGateway = ip == ctx.gatewayIp
                        val start = System.nanoTime()
                        val reachable = isSelf || isGateway || probeHost(ip)
                        val rttMs = ((System.nanoTime() - start) / 1_000_000L).coerceAtLeast(0L)

                        if (reachable) {
                            val hostName = try {
                                val resolved = InetAddress.getByName(ip).canonicalHostName
                                if (resolved != ip) resolved else ""
                            } catch (_: Exception) {
                                ""
                            }
                            val saved = savedDevices[ip]
                            val isNew = !isSelf && !isGateway && saved == null
                            val isTrusted = isSelf || isGateway || (saved?.trusted == true)
                            if (isNew) {
                                prefs.markLanDeviceSeen(ip)
                            }
                            val hint = when {
                                isSelf -> "This phone (OnePlus 11)"
                                isGateway -> "Wi-Fi Router / Gateway"
                                ssdpHints.containsKey(ip) -> ssdpHints[ip]!!
                                else -> inferHintFromHostname(hostName)
                            }
                            discovered[ip] = LanDevice(
                                ip = ip,
                                hostname = hostName,
                                deviceHint = hint,
                                isGateway = isGateway,
                                isSelf = isSelf,
                                isTrusted = isTrusted,
                                isNewUnknown = isNew,
                                latencyMs = if (isSelf) 0 else rttMs,
                                customLabel = saved?.label ?: ""
                            )
                        }
                        synchronized(lock) {
                            completed++
                            onProgress(completed.toFloat() / targets.size, discovered.size)
                        }
                    }
                }
            }
            jobs.awaitAll()
            ssdpJob.await()

            // Attach late SSDP hints if discovered after host probe
            val finalDevices = discovered.values.map { d ->
                val ssdp = ssdpHints[d.ip]
                if (!d.isSelf && !d.isGateway && !ssdp.isNullOrBlank() &&
                    (d.deviceHint.isBlank() || d.deviceHint == "Network Device")
                ) {
                    d.copy(deviceHint = ssdp)
                } else d
            }

            finalDevices.sortedWith(
                compareByDescending<LanDevice> { it.isGateway }
                    .thenByDescending { it.isSelf }
                    .thenByDescending { it.isNewUnknown }
                    .thenBy { NetUtils.ipv4StringToInt(it.ip) ?: Int.MAX_VALUE }
            )
        }
    }

    suspend fun scanPorts(ip: String): List<OpenPortResult> = withContext(Dispatchers.IO) {
        coroutineScope {
            val sem = Semaphore(16)
            COMMON_PORTS.map { def ->
                async(Dispatchers.IO) {
                    sem.withPermit {
                        if (isTcpPortOpen(ip, def.port, 550)) {
                            val banner = if (def.port in setOf(80, 8080, 21, 22)) {
                                grabBanner(ip, def.port)
                            } else ""
                            OpenPortResult(
                                port = def.port,
                                service = def.service,
                                risk = def.risk,
                                advice = def.advice,
                                banner = banner
                            )
                        } else null
                    }
                }
            }.awaitAll().filterNotNull().sortedBy { it.port }
        }
    }

    private fun probeHost(ip: String): Boolean {
        try {
            if (InetAddress.getByName(ip).isReachable(320)) return true
        } catch (_: Exception) {}
        // Many phones, IoT devices, and Windows PCs drop ICMP — probe common TCP ports quickly
        val quickPorts = intArrayOf(80, 443, 53, 22, 445, 554, 8080, 62078, 9100)
        for (port in quickPorts) {
            if (isTcpPortOpen(ip, port, 170)) return true
        }
        return false
    }

    private fun isTcpPortOpen(ip: String, port: Int, timeoutMs: Int): Boolean {
        return try {
            Socket().use { socket ->
                socket.connect(InetSocketAddress(ip, port), timeoutMs)
                true
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun grabBanner(ip: String, port: Int): String {
        return try {
            Socket().use { socket ->
                socket.soTimeout = 700
                socket.connect(InetSocketAddress(ip, port), 500)
                if (port == 80 || port == 8080) {
                    socket.getOutputStream().write("HEAD / HTTP/1.0\r\nHost: $ip\r\n\r\n".toByteArray())
                    socket.getOutputStream().flush()
                    val reader = BufferedReader(InputStreamReader(socket.getInputStream()))
                    var server = ""
                    repeat(10) {
                        val line = reader.readLine() ?: return@repeat
                        if (line.startsWith("Server:", ignoreCase = true)) {
                            server = line.substringAfter(':').trim()
                        }
                    }
                    server
                } else {
                    val buf = ByteArray(96)
                    val len = socket.getInputStream().read(buf)
                    if (len > 0) String(buf, 0, len).trim().replace(Regex("[^\\x20-\\x7E]"), "") else ""
                }
            }
        } catch (_: Exception) {
            ""
        }
    }

    private fun runSsdpDiscovery(hints: ConcurrentHashMap<String, String>) {
        val wifi = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
        val lock = wifi?.createMulticastLock("oneguard_ssdp")?.apply {
            setReferenceCounted(false)
            acquire()
        }
        var socket: DatagramSocket? = null
        try {
            val req = (
                "M-SEARCH * HTTP/1.1\r\n" +
                    "HOST: 239.255.255.250:1900\r\n" +
                    "MAN: \"ssdp:discover\"\r\n" +
                    "MX: 1\r\n" +
                    "ST: ssdp:all\r\n\r\n"
                ).toByteArray(Charsets.US_ASCII)

            socket = DatagramSocket()
            socket.soTimeout = 900
            val group = InetAddress.getByName("239.255.255.250")
            socket.send(DatagramPacket(req, req.size, group, 1900))

            val endMs = System.currentTimeMillis() + 1800L
            val buf = ByteArray(2048)
            while (System.currentTimeMillis() < endMs) {
                val pkt = DatagramPacket(buf, buf.size)
                try {
                    socket.receive(pkt)
                    val ip = pkt.address.hostAddress ?: continue
                    val body = String(pkt.data, 0, pkt.length, Charsets.US_ASCII)
                    val server = body.lineSequence()
                        .firstOrNull { it.startsWith("SERVER:", ignoreCase = true) }
                        ?.substringAfter(':')?.trim()
                    val friendly = when {
                        body.contains("chromecast", true) || body.contains("eureka", true) -> "Google Cast / Smart TV"
                        body.contains("roku", true) -> "Roku Streaming Device"
                        body.contains("samsung", true) -> "Samsung Smart Device"
                        body.contains("lg", true) && body.contains("webos", true) -> "LG WebOS TV"
                        body.contains("philips", true) || body.contains("hue", true) -> "Philips Hue / IoT"
                        body.contains("sonos", true) -> "Sonos Speaker"
                        body.contains("printer", true) || body.contains("epson", true) -> "Network Printer"
                        !server.isNullOrBlank() -> "UPnP · ${server.take(28)}"
                        else -> "UPnP Smart Device"
                    }
                    hints.putIfAbsent(ip, friendly)
                } catch (_: Exception) {
                    break
                }
            }
        } catch (_: Exception) {
            // Multicast may be restricted by router AP isolation
        } finally {
            try { socket?.close() } catch (_: Exception) {}
            try { lock?.release() } catch (_: Exception) {}
        }
    }

    private fun inferHintFromHostname(host: String): String {
        val h = host.lowercase()
        return when {
            "iphone" in h || "ipad" in h -> "Apple iOS Device"
            "macbook" in h || "imac" in h -> "Apple Mac"
            "oneplus" in h -> "OnePlus Device"
            "pixel" in h -> "Google Pixel"
            "galaxy" in h || "samsung" in h -> "Samsung Device"
            "desktop" in h || "laptop" in h || "win" in h -> "Windows PC"
            "router" in h || "gateway" in h -> "Router / Access Point"
            "printer" in h || "hp" in h || "epson" in h -> "Network Printer"
            "tv" in h || "firetv" in h || "chromecast" in h -> "Smart TV / Media"
            "esp" in h || "tuya" in h || "smart" in h -> "IoT Smart Device"
            else -> "Network Device"
        }
    }

    companion object {
        val COMMON_PORTS = listOf(
            PortDef(21, "FTP", RiskLevel.CRITICAL, "Unencrypted file transfer — disable or switch to SFTP."),
            PortDef(22, "SSH", RiskLevel.INFO, "Ensure key-based auth and strong passwords are enabled."),
            PortDef(23, "Telnet", RiskLevel.CRITICAL, "Insecure plaintext remote shell — disable immediately."),
            PortDef(25, "SMTP", RiskLevel.WARNING, "Mail relay port — ensure not open to untrusted devices."),
            PortDef(53, "DNS", RiskLevel.INFO, "Local DNS resolver service."),
            PortDef(80, "HTTP", RiskLevel.WARNING, "Unencrypted web interface — check if HTTPS is available."),
            PortDef(110, "POP3", RiskLevel.WARNING, "Unencrypted email retrieval protocol."),
            PortDef(139, "NetBIOS", RiskLevel.WARNING, "Legacy Windows file sharing — restrict to trusted LANs."),
            PortDef(143, "IMAP", RiskLevel.WARNING, "Unencrypted IMAP — prefer IMAPS (993)."),
            PortDef(443, "HTTPS", RiskLevel.SAFE, "Encrypted web / management interface."),
            PortDef(445, "SMB", RiskLevel.CRITICAL, "Windows/NAS file sharing — frequent ransomware target. Disable if unused."),
            PortDef(548, "AFP", RiskLevel.WARNING, "Legacy Apple file sharing protocol."),
            PortDef(554, "RTSP", RiskLevel.WARNING, "IP camera video stream — confirm strong auth is set."),
            PortDef(1883, "MQTT", RiskLevel.WARNING, "Unencrypted IoT message broker — verify authentication."),
            PortDef(3306, "MySQL", RiskLevel.CRITICAL, "Database exposed on LAN — bind to localhost or firewall it."),
            PortDef(3389, "RDP", RiskLevel.CRITICAL, "Remote Desktop exposed — keep off public/shared Wi-Fi."),
            PortDef(5000, "UPnP / AirPlay", RiskLevel.INFO, "Media casting or local service endpoint."),
            PortDef(5353, "mDNS", RiskLevel.SAFE, "Zero-config local service discovery."),
            PortDef(5900, "VNC", RiskLevel.CRITICAL, "Remote screen access — weak auth risk; tunnel via SSH/VPN."),
            PortDef(6379, "Redis", RiskLevel.CRITICAL, "Unauthenticated Redis databases are heavily targeted."),
            PortDef(8080, "HTTP-Alt", RiskLevel.WARNING, "Alternate web admin or dev server."),
            PortDef(8443, "HTTPS-Alt", RiskLevel.SAFE, "Encrypted alternate web service."),
            PortDef(9100, "JetDirect", RiskLevel.INFO, "Raw network printer port."),
            PortDef(62078, "Apple Sync", RiskLevel.INFO, "Standard iPhone/iPad Wi-Fi sync daemon.")
        )
    }
}
