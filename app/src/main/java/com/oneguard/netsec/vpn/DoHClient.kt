package com.oneguard.netsec.vpn

import com.oneguard.netsec.data.DnsResolver
import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Resilient encrypted DNS resolver engine:
 * 1. Hedged DoH Racing (fires primary + secondary DoH simultaneously, takes fastest valid reply)
 * 2. Automatic DoT (port 853, RFC 7858) fallback if DoH fails or is throttled
 * 3. Protected UDP fallback only when explicitly needed
 */
object DoHClient {

    private val hedgePool = Executors.newFixedThreadPool(12) { r ->
        Thread(r, "OneGuard-DoH-Race").apply { isDaemon = true }
    }

    data class ForwardResult(
        val responseBytes: ByteArray?,
        val transport: String,
        val latencyMs: Long,
        val error: String? = null
    )

    internal fun selectRaceCandidates(selected: List<DnsResolver>): List<DnsResolver> {
        val unique = selected.distinct().ifEmpty { listOf(DnsResolver.CLOUDFLARE_SEC) }
        return if (unique.size >= 2) {
            unique
        } else {
            val primary = unique.first()
            val backup = if (primary == DnsResolver.CLOUDFLARE_SEC) DnsResolver.QUAD9 else DnsResolver.CLOUDFLARE_SEC
            listOf(primary, backup)
        }
    }

    fun resolve(
        queryBytes: ByteArray,
        resolver: DnsResolver,
        useDoh: Boolean,
        hedgedRacing: Boolean = true,
        dotFallback: Boolean = true,
        protectSocket: (Socket) -> Boolean,
        protectDatagram: (DatagramSocket) -> Boolean
    ): ForwardResult = resolve(
        queryBytes = queryBytes,
        resolvers = listOf(resolver),
        useDoh = useDoh,
        hedgedRacing = hedgedRacing,
        dotFallback = dotFallback,
        protectSocket = protectSocket,
        protectDatagram = protectDatagram
    )

    fun resolve(
        queryBytes: ByteArray,
        resolvers: List<DnsResolver>,
        useDoh: Boolean,
        hedgedRacing: Boolean = true,
        dotFallback: Boolean = true,
        protectSocket: (Socket) -> Boolean,
        protectDatagram: (DatagramSocket) -> Boolean
    ): ForwardResult {
        val ordered = resolvers.distinct().ifEmpty { listOf(DnsResolver.CLOUDFLARE_SEC) }
        val start = System.currentTimeMillis()
        if (useDoh) {
            if (hedgedRacing) {
                val candidates = selectRaceCandidates(ordered)
                val winner = raceDoh(queryBytes, candidates, protectSocket)
                if (winner != null) {
                    val label = if (ordered.size >= 2) "DoH Race ${ordered.size} (${winner.second.displayName})" else "DoH Race (${winner.second.displayName})"
                    return ForwardResult(winner.first, label, System.currentTimeMillis() - start)
                }
            } else {
                for (r in ordered) {
                    val dohRes = resolveOverDohRaw(queryBytes, r, protectSocket)
                    if (dohRes != null) {
                        return ForwardResult(dohRes, "DoH (${r.displayName})", System.currentTimeMillis() - start)
                    }
                }
            }
        }

        if (dotFallback) {
            for (r in ordered) {
                val dotRes = DoTClient.resolve(queryBytes, r, protectSocket)
                if (dotRes != null) {
                    return ForwardResult(dotRes, "DoT/853 (${r.displayName})", System.currentTimeMillis() - start)
                }
            }
        }

        for (r in ordered) {
            val udpRes = resolveOverUdp(queryBytes, r.ip, protectDatagram)
            if (udpRes != null) {
                val elapsed = System.currentTimeMillis() - start
                val tag = if (useDoh) "UDP fallback (${r.displayName})" else "UDP (${r.displayName})"
                return ForwardResult(udpRes, tag, elapsed)
            }
        }
        return ForwardResult(null, "Failed", System.currentTimeMillis() - start, "All ${ordered.size} upstream resolver(s) timed out")
    }

    private fun raceDoh(
        queryBytes: ByteArray,
        candidates: List<DnsResolver>,
        protectSocket: (Socket) -> Boolean
    ): Pair<ByteArray, DnsResolver>? {
        val winner = AtomicReference<Pair<ByteArray, DnsResolver>?>(null)
        val done = CountDownLatch(1)
        val total = candidates.size
        val finishedCount = java.util.concurrent.atomic.AtomicInteger(0)

        for (r in candidates) {
            try {
                hedgePool.execute {
                    try {
                        val res = resolveOverDohRaw(queryBytes, r, protectSocket)
                        if (res != null && winner.compareAndSet(null, res to r)) {
                            done.countDown()
                        }
                    } finally {
                        if (finishedCount.incrementAndGet() >= total) {
                            done.countDown()
                        }
                    }
                }
            } catch (_: Throwable) {
                if (finishedCount.incrementAndGet() >= total) done.countDown()
            }
        }
        try { done.await(3200L, TimeUnit.MILLISECONDS) } catch (_: InterruptedException) {}
        return winner.get()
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

            rawSocket = Socket()
            if (!protectSocket(rawSocket)) {
                return null
            }
            rawSocket.soTimeout = 2800
            rawSocket.connect(InetSocketAddress(resolver.ip, 443), 2400)

            val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
            sslSocket = factory.createSocket(rawSocket, host, 443, true) as SSLSocket
            sslSocket.soTimeout = 2800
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

            readHttpDnsBody(sslSocket.inputStream)
        } catch (_: Exception) {
            null
        } finally {
            try { sslSocket?.close() } catch (_: Exception) {}
            try { rawSocket?.close() } catch (_: Exception) {}
        }
    }

    internal fun readHttpDnsBody(input: java.io.InputStream, maxBytes: Int = 65536): ByteArray? {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(4096)
        var boundary = -1
        var expectedLen = -1
        var isChunked = false

        while (out.size() < maxBytes) {
            val r = input.read(buf)
            if (r <= 0) break
            out.write(buf, 0, r.coerceAtMost(maxBytes - out.size()))
            val raw = out.toByteArray()
            if (boundary < 0) {
                for (i in 0 until raw.size - 3) {
                    if (raw[i] == 13.toByte() && raw[i + 1] == 10.toByte() &&
                        raw[i + 2] == 13.toByte() && raw[i + 3] == 10.toByte()
                    ) {
                        boundary = i
                        val hdr = String(raw, 0, boundary, Charsets.US_ASCII)
                        val statusLine = hdr.lineSequence().firstOrNull() ?: return null
                        if (!statusLine.contains(" 200")) return null
                        isChunked = hdr.contains("transfer-encoding: chunked", ignoreCase = true)
                        hdr.lineSequence().firstOrNull { it.startsWith("content-length:", ignoreCase = true) }
                            ?.substringAfter(':')
                            ?.trim()
                            ?.toIntOrNull()
                            ?.let { expectedLen = it }
                        break
                    }
                }
            }
            if (boundary >= 0) {
                val bodySize = raw.size - (boundary + 4)
                if (expectedLen >= 0 && bodySize >= expectedLen) {
                    val body = raw.copyOfRange(boundary + 4, boundary + 4 + expectedLen)
                    return if (body.size >= 12) body else null
                }
                if (isChunked && raw.size >= boundary + 9) {
                    val body = raw.copyOfRange(boundary + 4, raw.size)
                    val tail = String(body, (body.size - 7).coerceAtLeast(0), body.size.coerceAtMost(7), Charsets.US_ASCII)
                    if (tail.contains("0\r\n\r\n")) {
                        return decodeChunked(body)
                    }
                }
            }
        }
        return parseHttpBody(out.toByteArray())
    }

    internal fun parseHttpBody(raw: ByteArray): ByteArray? {
        if (raw.isEmpty()) return null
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

        val body = raw.copyOfRange(boundary + 4, raw.size)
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
            socket.soTimeout = 2200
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
            val json = org.json.JSONObject(conn.inputStream.bufferedReader().readText())
            val answers = json.optJSONArray("Answer") ?: return emptyList<String>() to (System.currentTimeMillis() - start)
            val ips = mutableListOf<String>()
            val expectedType = if (recordType == "AAAA") 28 else 1
            for (i in 0 until answers.length()) {
                val obj = answers.getJSONObject(i)
                if (obj.optInt("type") == expectedType) {
                    obj.optString("data").takeIf { it.isNotBlank() }?.let { ips.add(it) }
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
