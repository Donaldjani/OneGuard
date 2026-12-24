package com.oneguard.netsec.security

import com.oneguard.netsec.data.OpenPortResult
import com.oneguard.netsec.data.RiskLevel
import com.oneguard.netsec.data.RouterCheckReport
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

object WolAndRouterHelper {

    suspend fun sendWakeOnLan(macRaw: String, broadcastIp: String = "255.255.255.255"): Result<String> =
        withContext(Dispatchers.IO) {
            val hex = macRaw.replace(Regex("[^0-9A-Fa-f]"), "")
            if (hex.length != 12) {
                return@withContext Result.failure(IllegalArgumentException("Enter a valid 12-hex MAC address (e.g. AA:BB:CC:DD:EE:FF)."))
            }
            return@withContext try {
                val mac = ByteArray(6) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
                val packet = ByteArray(6 + 16 * 6)
                for (i in 0 until 6) packet[i] = 0xFF.toByte()
                for (i in 0 until 16) System.arraycopy(mac, 0, packet, 6 + i * 6, 6)

                DatagramSocket().use { socket ->
                    socket.broadcast = true
                    val addr = InetAddress.getByName(broadcastIp)
                    socket.send(DatagramPacket(packet, packet.size, addr, 9))
                    socket.send(DatagramPacket(packet, packet.size, addr, 7))
                }
                Result.success("Magic packet sent to ${mac.joinToString(":") { "%02X".format(it) }}")
            } catch (e: Exception) {
                Result.failure(e)
            }
        }

    suspend fun checkRouterSecurity(gatewayIp: String): RouterCheckReport = withContext(Dispatchers.IO) {
        if (gatewayIp.isBlank() || gatewayIp == "—") {
            return@withContext RouterCheckReport(gatewayIp, false, emptyList(), "No Wi-Fi gateway detected.", RiskLevel.INFO)
        }
        val checks = listOf(
            Triple(21, "FTP", RiskLevel.CRITICAL to "Disable FTP on router admin."),
            Triple(22, "SSH", RiskLevel.INFO to "Use key auth only on router."),
            Triple(23, "Telnet", RiskLevel.CRITICAL to "Disable Telnet immediately!"),
            Triple(53, "DNS", RiskLevel.SAFE to "Standard LAN DNS responder."),
            Triple(80, "HTTP Admin", RiskLevel.WARNING to "Prefer HTTPS (443) for router login."),
            Triple(443, "HTTPS Admin", RiskLevel.SAFE to "Encrypted admin panel."),
            Triple(445, "SMB", RiskLevel.CRITICAL to "Disable router USB file sharing on untrusted LANs."),
            Triple(5000, "UPnP", RiskLevel.WARNING to "Disable UPnP if unused to prevent silent port forwards."),
            Triple(8080, "HTTP-Alt", RiskLevel.WARNING to "Check if remote web admin is exposed.")
        )
        val open = mutableListOf<OpenPortResult>()
        checks.forEach { (port, svc, pair) ->
            val ok = try {
                Socket().use { it.connect(InetSocketAddress(gatewayIp, port), 350); true }
            } catch (_: Exception) { false }
            if (ok) open.add(OpenPortResult(port, svc, pair.first, pair.second))
        }

        val hasCrit = open.any { it.risk == RiskLevel.CRITICAL }
        val hasWarn = open.any { it.risk == RiskLevel.WARNING }
        val (level, summary) = when {
            open.isEmpty() -> RiskLevel.SAFE to "No risky admin/legacy ports responded on $gatewayIp."
            hasCrit -> RiskLevel.CRITICAL to "High-risk router services exposed (${open.filter { it.risk == RiskLevel.CRITICAL }.joinToString { it.service }})."
            hasWarn -> RiskLevel.WARNING to "Router exposes unencrypted HTTP or UPnP — harden admin settings."
            else -> RiskLevel.SAFE to "Only expected/encrypted services detected on $gatewayIp."
        }
        RouterCheckReport(gatewayIp, open.isNotEmpty(), open, summary, level)
    }
}
