package com.oneguard.netsec.vpn

import com.oneguard.netsec.data.DnsResolver
import java.io.DataInputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * RFC 7858 DNS-over-TLS (port 853) client using VPN-protected sockets and direct resolver IP + SNI.
 * Provides encrypted protocol fallback when DoH (port 443) is throttled or blocked by an ISP/Wi-Fi.
 */
object DoTClient {

    fun resolve(
        queryBytes: ByteArray,
        resolver: DnsResolver,
        protectSocket: (Socket) -> Boolean
    ): ByteArray? {
        var rawSocket: Socket? = null
        var sslSocket: SSLSocket? = null
        return try {
            val host = URL(resolver.dohUrl).host
            rawSocket = Socket()
            if (!protectSocket(rawSocket)) return null
            rawSocket.soTimeout = 3500
            rawSocket.connect(InetSocketAddress(resolver.ip, 853), 3000)

            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            sslSocket = factory.createSocket(rawSocket, host, 853, true) as SSLSocket
            sslSocket.soTimeout = 3500
            sslSocket.sslParameters = SSLParameters().apply {
                serverNames = listOf(SNIHostName(host))
                endpointIdentificationAlgorithm = "HTTPS"
            }
            sslSocket.startHandshake()

            // RFC 7858 2-byte big-endian length prefix
            val framed = ByteArray(2 + queryBytes.size)
            framed[0] = ((queryBytes.size ushr 8) and 0xFF).toByte()
            framed[1] = (queryBytes.size and 0xFF).toByte()
            System.arraycopy(queryBytes, 0, framed, 2, queryBytes.size)

            val out = sslSocket.outputStream
            out.write(framed)
            out.flush()

            val dis = DataInputStream(sslSocket.inputStream)
            val respLen = dis.readUnsignedShort()
            if (respLen < 12 || respLen > 8192) return null
            val resp = ByteArray(respLen)
            dis.readFully(resp)
            resp
        } catch (_: Exception) {
            null
        } finally {
            try { sslSocket?.close() } catch (_: Exception) {}
            try { rawSocket?.close() } catch (_: Exception) {}
        }
    }

    fun probePort853(ip: String, timeoutMs: Int = 2500): Boolean {
        return try {
            Socket().use { s ->
                s.connect(InetSocketAddress(ip, 853), timeoutMs)
                true
            }
        } catch (_: Exception) {
            false
        }
    }
}
