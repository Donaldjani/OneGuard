package com.oneguard.netsec.vpn

import com.oneguard.netsec.data.DnsResolver
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Resolves DNS wire queries over encrypted DNS-over-HTTPS (RFC 8484) directly to the
 * resolver's IP address using a protected socket so there is never a DNS bootstrap or VPN loop.
 * Falls back cleanly to a protected UDP DNS query if DoH fails.
 */
object DoHClient {

    data class ForwardResult(
        val responseBytes: ByteArray?,
        val transport: String,
        val latencyMs: Long,
        val error: String? = null
    )

    fun resolve(
        queryBytes: ByteArray,
        resolver: DnsResolver,
        useDoh: Boolean,
        protectSocket: (Socket) -> Boolean,
        protectDatagram: (DatagramSocket) -> Boolean
    ): ForwardResult {
        val start = System.currentTimeMillis()
        if (useDoh) {
            val dohRes = resolveOverDohRaw(queryBytes, resolver, protectSocket)
            if (dohRes != null) {
                return ForwardResult(dohRes, "DoH", System.currentTimeMillis() - start)
            }
        }
        val udpRes = resolveOverUdp(queryBytes, resolver.ip, protectDatagram)
        val elapsed = System.currentTimeMillis() - start
        return if (udpRes != null) {
            ForwardResult(
                udpRes,
                if (useDoh) "UDP (fallback)" else "UDP",
                elapsed
            )
        } else {
            ForwardResult(null, if (useDoh) "DoH" else "UDP", elapsed, "Upstream timeout")
        }
    }

    private fun resolveOverDohRaw(
        queryBytes: ByteArray,
        resolver: DnsResolver,
        protectSocket: (Socket) -> Boolean
    ): ByteArray? {
        var rawSocket: Socket? = null
        var sslSocket: SSLSocket? = null
        return try {
            val url = URL(resolver.dohUrl)
            val host = url.host
            val path = url.path.ifEmpty { "/dns-query" }

            // Connect plain TCP socket directly to the resolver IP and protect() before connect
            rawSocket = Socket()
            protectSocket(rawSocket)
            rawSocket.soTimeout = 3500
            rawSocket.connect(InetSocketAddress(resolver.ip, 443), 3000)

            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            sslSocket = factory.createSocket(rawSocket, host, 443, true) as SSLSocket
            sslSocket.soTimeout = 3500

            // Enforce SNI and standard HTTPS hostname verification against the resolver host
            val sslParams = SSLParameters().apply {
                serverNames = listOf(SNIHostName(host))
                endpointIdentificationAlgorithm = "HTTPS"
            }
            sslSocket.sslParameters = sslParams
            sslSocket.startHandshake()

            val header = buildString {
                append("POST $path HTTP/1.1\r\n")
                append("Host: $host\r\n")
                append("Accept: application/dns-message\r\n")
                append("Content-Type: application/dns-message\r\n")
                append("Content-Length: ${queryBytes.size}\r\n")
                append("Connection: close\r\n\r\n")
            }.toByteArray(Charsets.US_ASCII)

            val out = sslSocket.outputStream
            out.write(header)
            out.write(queryBytes)
            out.flush()

            val rawResp = sslSocket.inputStream.readBytes()
            parseHttpBody(rawResp)
        } catch (_: Exception) {
            null
        } finally {
            try { sslSocket?.close() } catch (_: Exception) {}
            try { rawSocket?.close() } catch (_: Exception) {}
        }
    }

    private fun parseHttpBody(raw: ByteArray): ByteArray? {
        if (raw.isEmpty()) return null
        // Find \r\n\r\n boundary
        var boundary = -1
        for (i in 0 until raw.size - 3) {
            if (raw[i] == 13.toByte() && raw[i + 1] == 10.toByte() &&
                raw[i + 2] == 13.toByte() && raw[i + 3] == 10.toByte()
            ) {
                boundary = i
                break
            }
        }
        if (boundary < 0) return null
        val headerText = String(raw, 0, boundary, Charsets.US_ASCII)
        val statusLine = headerText.lineSequence().firstOrNull() ?: return null
        if (!statusLine.contains(" 200")) return null

        val bodyStart = boundary + 4
        val body = raw.copyOfRange(bodyStart, raw.size)
        return if (headerText.contains("transfer-encoding: chunked", ignoreCase = true)) {
            decodeChunked(body)
        } else {
            if (body.size >= 12) body else null
        }
    }

    private fun decodeChunked(body: ByteArray): ByteArray? {
        val out = ByteArrayOutputStream()
        var pos = 0
        while (pos < body.size) {
            var lineEnd = -1
            for (i in pos until body.size - 1) {
                if (body[i] == 13.toByte() && body[i + 1] == 10.toByte()) {
                    lineEnd = i
                    break
                }
            }
            if (lineEnd < 0) break
            val sizeHex = String(body, pos, lineEnd - pos, Charsets.US_ASCII).substringBefore(';').trim()
            val chunkSize = sizeHex.toIntOrNull(16) ?: break
            if (chunkSize == 0) break
            val dataStart = lineEnd + 2
            val dataEnd = (dataStart + chunkSize).coerceAtMost(body.size)
            out.write(body, dataStart, dataEnd - dataStart)
            pos = dataEnd + 2
        }
        val bytes = out.toByteArray()
        return if (bytes.size >= 12) bytes else null
    }

    private fun resolveOverUdp(
        queryBytes: ByteArray,
        resolverIp: String,
        protectDatagram: (DatagramSocket) -> Boolean
    ): ByteArray? {
        var socket: DatagramSocket? = null
        return try {
            socket = DatagramSocket()
            protectDatagram(socket)
            socket.soTimeout = 2500
            val addr = InetAddress.getByName(resolverIp)
            socket.send(DatagramPacket(queryBytes, queryBytes.size, addr, 53))
            val recvBuf = ByteArray(2048)
            val recvPacket = DatagramPacket(recvBuf, recvBuf.size)
            socket.receive(recvPacket)
            recvBuf.copyOfRange(0, recvPacket.length)
        } catch (_: Exception) {
            null
        } finally {
            try { socket?.close() } catch (_: Exception) {}
        }
    }

    /**
     * Convenience helper for non-VPN diagnostic DoH JSON queries.
     */
    fun queryDohJson(resolver: DnsResolver, domain: String, recordType: String = "A"): Pair<List<String>, Long> {
        val start = System.currentTimeMillis()
        var conn: HttpsURLConnection? = null
        return try {
            val encoded = java.net.URLEncoder.encode(domain, "UTF-8")
            val sep = if (resolver.dohJsonUrl.contains('?')) '&' else '?'
            val url = URL("${resolver.dohJsonUrl}${sep}name=$encoded&type=$recordType")
            conn = (url.openConnection() as HttpsURLConnection).apply {
                connectTimeout = 4000
                readTimeout = 4000
                requestMethod = "GET"
                setRequestProperty("Accept", "application/dns-json")
            }
            if (conn.responseCode !in 200..299) {
                return emptyList<String>() to (System.currentTimeMillis() - start)
            }
            val text = conn.inputStream.bufferedReader().readText()
            val json = org.json.JSONObject(text)
            val answers = json.optJSONArray("Answer") ?: return emptyList<String>() to (System.currentTimeMillis() - start)
            val ips = mutableListOf<String>()
            val expectedType = if (recordType == "AAAA") 28 else 1
            for (i in 0 until answers.length()) {
                val obj = answers.getJSONObject(i)
                if (obj.optInt("type") == expectedType) {
                    val data = obj.optString("data")
                    if (data.isNotBlank()) ips.add(data)
                }
            }
            ips to (System.currentTimeMillis() - start)
        } catch (_: Exception) {
            emptyList<String>() to (System.currentTimeMillis() - start)
        } finally {
            conn?.disconnect()
        }
    }
}
