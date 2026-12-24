package com.oneguard.netsec.security

import android.content.Context
import android.net.Network
import android.os.Environment
import com.oneguard.netsec.data.DnsResolver
import com.oneguard.netsec.vpn.DoHClient
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.util.concurrent.atomic.AtomicLongArray
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

data class StreamProgress(
    val streamIndex: Int,
    val downloadedBytes: Long,
    val totalBytes: Long,
    val mbps: Double,
    val interfaceLabel: String = "Default"
)

data class MultiStreamSpeedReport(
    val running: Boolean = false,
    val success: Boolean = false,
    val streamCount: Int = 4,
    val dualLinkBonded: Boolean = false,
    val wifiMbps: Double = 0.0,
    val cellularMbps: Double = 0.0,
    val aggregateMbps: Double = 0.0,
    val peakMbps: Double = 0.0,
    val latencyMs: Double = -1.0,
    val totalBytes: Long = 0L,
    val durationMs: Long = 0L,
    val progress: Float = 0f,
    val serverLabel: String = "Cloudflare Edge",
    val bondingNote: String = "",
    val streams: List<StreamProgress> = emptyList(),
    val error: String = ""
)

data class MultiStreamDownloadReport(
    val url: String,
    val running: Boolean = false,
    val success: Boolean = false,
    val streamCount: Int = 1,
    val dualLinkBonded: Boolean = false,
    val wifiMbps: Double = 0.0,
    val cellularMbps: Double = 0.0,
    val rangeSupported: Boolean = false,
    val totalBytes: Long = 0L,
    val downloadedBytes: Long = 0L,
    val aggregateMbps: Double = 0.0,
    val progress: Float = 0f,
    val savedPath: String = "",
    val bondingNote: String = "",
    val streams: List<StreamProgress> = emptyList(),
    val error: String = ""
)

/**
 * True physical Wi-Fi + active Cellular (5G/4G) dual-link multi-stream speed test & downloader:
 * - Binds even streams to physical Wi-Fi (wlan0) and odd streams to physical Cellular (rmnet_data*)
 *   using network.bindSocket() + network.getByName() / network.openConnection().
 * - Manually follows HTTP 301/302/303/307/308 redirects on the SAME bound Network so cross-host
 *   CDN redirects never snap back to Wi-Fi only.
 * - Reports exact per-radio Mbps and an honest bonding note explaining what happened.
 */
class MultiStreamDownloader(private val context: Context) {

    private data class SpeedEndpoint(
        val label: String,
        val host: String,
        val pathTemplate: String,
        val fallbackIps: List<String> = emptyList()
    )

    private val speedEndpoints = listOf(
        SpeedEndpoint(
            label = "Cloudflare Edge",
            host = "speed.cloudflare.com",
            pathTemplate = "/__down?bytes=%BYTES%&stream=%STREAM%",
            fallbackIps = listOf("104.16.132.229", "104.16.133.229")
        ),
        SpeedEndpoint(
            label = "OVH Proof CDN",
            host = "proof.ovh.net",
            pathTemplate = "/files/10Mb.dat",
            fallbackIps = emptyList()
        ),
        SpeedEndpoint(
            label = "Hetzner CDN",
            host = "ash-speed.hetzner.com",
            pathTemplate = "/100MB.bin",
            fallbackIps = emptyList()
        )
    )

    private fun resolveHostOnNetwork(host: String, fallbackIps: List<String>, network: Network?): String? {
        if (network != null) {
            try {
                val ip = network.getByName(host).hostAddress
                if (!ip.isNullOrBlank()) return ip
            } catch (_: Exception) {}
        }
        try {
            val ip = InetAddress.getByName(host).hostAddress
            if (!ip.isNullOrBlank()) return ip
        } catch (_: Exception) {}
        try {
            val (ips, _) = DoHClient.queryDohJson(DnsResolver.CLOUDFLARE, host, "A")
            val first = ips.firstOrNull { it.isNotBlank() }
            if (first != null) return first
        } catch (_: Exception) {}
        return fallbackIps.firstOrNull()
    }

    private fun measureTcpLatency(ip: String, port: Int, network: Network?): Double {
        var best = Double.MAX_VALUE
        repeat(2) {
            val start = System.nanoTime()
            try {
                Socket().use { s ->
                    if (network != null) try { network.bindSocket(s) } catch (_: Exception) {}
                    s.connect(InetSocketAddress(ip, port), 3000)
                }
                val ms = (System.nanoTime() - start) / 1_000_000.0
                if (ms < best) best = ms
            } catch (_: Exception) {}
        }
        return if (best == Double.MAX_VALUE) -1.0 else best
    }

    private fun openBoundWithRedirects(
        startUrl: String,
        method: String,
        rangeHeader: String?,
        boundNet: Network?,
        maxRedirects: Int = 5
    ): Pair<HttpURLConnection, Boolean> {
        var current = startUrl
        var stayedBound = boundNet != null
        for (hop in 0..maxRedirects) {
            val u = URL(current)
            val rawConn = if (boundNet != null && stayedBound) {
                try {
                    boundNet.openConnection(u)
                } catch (_: Exception) {
                    stayedBound = false
                    u.openConnection()
                }
            } else {
                u.openConnection()
            }
            val conn = (rawConn as HttpURLConnection).apply {
                requestMethod = method
                connectTimeout = 7000
                readTimeout = 15000
                instanceFollowRedirects = false // manually preserve boundNet across redirects!
                setRequestProperty("User-Agent", "OneGuard-DualLink/1.5")
                if (!rangeHeader.isNullOrBlank()) setRequestProperty("Range", rangeHeader)
            }
            val code = conn.responseCode
            if (code in listOf(301, 302, 303, 307, 308)) {
                val loc = conn.getHeaderField("Location")
                conn.disconnect()
                if (loc.isNullOrBlank() || hop == maxRedirects) {
                    throw IllegalStateException("Redirect failed (HTTP $code)")
                }
                current = URL(u, loc).toString()
                continue
            }
            return conn to stayedBound
        }
        throw IllegalStateException("Too many redirects")
    }

    suspend fun runParallelSpeedTest(
        streamCount: Int = 4,
        bytesPerStream: Int = 3_500_000,
        wifiNetwork: Network? = null,
        cellularNetwork: Network? = null,
        wifiIface: String = "",
        cellIface: String = "",
        onUpdate: (MultiStreamSpeedReport) -> Unit
    ): MultiStreamSpeedReport = withContext(Dispatchers.IO) {
        val count = streamCount.coerceIn(1, 8)
        val dualRequested = wifiNetwork != null && cellularNetwork != null && count >= 2
        val totalTarget = bytesPerStream.toLong() * count
        val initialNote = when {
            dualRequested -> "Bonding Wi-Fi (${wifiIface.ifBlank { "wlan" }}) + 5G/4G (${cellIface.ifBlank { "cell" }})…"
            wifiNetwork != null -> "Wi-Fi only (${wifiIface.ifBlank { "wlan" }}) — turn ON Mobile Data to bond 5G/4G"
            cellularNetwork != null -> "5G/4G only (${cellIface.ifBlank { "cell" }}) — connect Wi-Fi to bond both radios"
            else -> "Using default network route"
        }
        onUpdate(MultiStreamSpeedReport(running = true, streamCount = count, dualLinkBonded = dualRequested, bondingNote = initialNote, progress = 0.02f))

        var chosenEndpoint: SpeedEndpoint? = null
        var defaultIp: String? = null
        var latencyMs = -1.0
        for (ep in speedEndpoints) {
            val ip = resolveHostOnNetwork(ep.host, ep.fallbackIps, wifiNetwork ?: cellularNetwork)
            if (ip != null) {
                val rtt = measureTcpLatency(ip, 443, wifiNetwork ?: cellularNetwork)
                if (rtt >= 0.0) {
                    chosenEndpoint = ep
                    defaultIp = ip
                    latencyMs = rtt
                    break
                }
            }
        }

        if (chosenEndpoint == null || defaultIp == null) {
            val fail = MultiStreamSpeedReport(
                running = false,
                success = false,
                streamCount = count,
                dualLinkBonded = false,
                latencyMs = -1.0,
                progress = 0f,
                bondingNote = initialNote,
                error = "Could not reach any speed-test server. Check Wi-Fi/5G connectivity."
            )
            onUpdate(fail)
            return@withContext fail
        }

        val streamLabels = Array(count) { idx ->
            when {
                dualRequested -> if (idx % 2 == 0) "Wi-Fi" else "5G/4G"
                wifiNetwork != null -> "Wi-Fi"
                cellularNetwork != null -> "5G/4G"
                else -> "Default"
            }
        }

        val perStreamBytes = AtomicLongArray(count)
        val startNs = System.nanoTime()
        var peakMbps = 0.0
        var lastEmitNs = 0L
        val emitLock = Any()

        fun buildSnapshot(done: Boolean, errorMsg: String = ""): MultiStreamSpeedReport {
            val nowNs = System.nanoTime()
            val elapsedSec = ((nowNs - startNs) / 1_000_000_000.0).coerceAtLeast(0.05)
            val streamList = (0 until count).map { idx ->
                val b = perStreamBytes.get(idx)
                val mbps = (b * 8.0) / (elapsedSec * 1_000_000.0)
                StreamProgress(idx + 1, b, bytesPerStream.toLong(), mbps, streamLabels[idx])
            }
            val wifiMbps = streamList.filter { it.interfaceLabel == "Wi-Fi" }.sumOf { it.mbps }
            val cellMbps = streamList.filter { it.interfaceLabel == "5G/4G" }.sumOf { it.mbps }
            val bonded = dualRequested && wifiMbps > 0.05 && cellMbps > 0.05
            val sumBytes = streamList.sumOf { it.downloadedBytes }
            val aggMbps = (sumBytes * 8.0) / (elapsedSec * 1_000_000.0)
            if (aggMbps > peakMbps) peakMbps = aggMbps
            val success = done && errorMsg.isBlank() && sumBytes > 0L
            val prog = when {
                success -> 1f
                done -> 0f
                else -> (sumBytes.toFloat() / totalTarget).coerceIn(0.02f, 0.99f)
            }
            val note = when {
                bonded -> "Bonded 2 radios: Wi-Fi (${wifiIface.ifBlank { "wlan" }}) + 5G/4G (${cellIface.ifBlank { "cell" }})"
                dualRequested && done -> "5G/4G stream could not bind/transfer — check Mobile Data or battery saver"
                else -> initialNote
            }
            return MultiStreamSpeedReport(
                running = !done,
                success = success,
                streamCount = count,
                dualLinkBonded = bonded,
                wifiMbps = wifiMbps,
                cellularMbps = cellMbps,
                aggregateMbps = aggMbps,
                peakMbps = peakMbps,
                latencyMs = latencyMs,
                totalBytes = sumBytes,
                durationMs = (nowNs - startNs) / 1_000_000L,
                progress = prog,
                serverLabel = chosenEndpoint.label,
                bondingNote = note,
                streams = streamList,
                error = errorMsg
            )
        }

        val errors = mutableListOf<String>()
        coroutineScope {
            (0 until count).map { idx ->
                val boundNet = when {
                    dualRequested -> if (idx % 2 == 0) wifiNetwork else cellularNetwork
                    else -> wifiNetwork ?: cellularNetwork
                }
                async(Dispatchers.IO) {
                    val path = chosenEndpoint.pathTemplate
                        .replace("%BYTES%", bytesPerStream.toString())
                        .replace("%STREAM%", idx.toString())
                    var rawSock: Socket? = null
                    var sslSock: SSLSocket? = null
                    try {
                        val targetIp = resolveHostOnNetwork(chosenEndpoint.host, chosenEndpoint.fallbackIps, boundNet) ?: defaultIp
                        rawSock = Socket()
                        rawSock.soTimeout = 10000
                        var boundOk = false
                        if (boundNet != null) {
                            try {
                                boundNet.bindSocket(rawSock)
                                boundOk = true
                            } catch (_: Exception) {
                                boundOk = false
                            }
                        }
                        if (!boundOk && dualRequested) streamLabels[idx] = "Default"
                        rawSock.connect(InetSocketAddress(targetIp, 443), 5000)

                        val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
                        sslSock = factory.createSocket(rawSock, chosenEndpoint.host, 443, true) as SSLSocket
                        sslSock.soTimeout = 10000
                        sslSock.sslParameters = SSLParameters().apply {
                            serverNames = listOf(SNIHostName(chosenEndpoint.host))
                            endpointIdentificationAlgorithm = "HTTPS"
                        }
                        sslSock.startHandshake()

                        val req = (
                            "GET $path HTTP/1.1\r\n" +
                                "Host: ${chosenEndpoint.host}\r\n" +
                                "User-Agent: OneGuard-DualLink/1.5\r\n" +
                                "Connection: close\r\n\r\n"
                            ).toByteArray(Charsets.US_ASCII)
                        sslSock.outputStream.write(req)
                        sslSock.outputStream.flush()

                        val input = sslSock.inputStream
                        val buf = ByteArray(65536)
                        var headerParsed = false
                        var headerAcc = ByteArray(0)
                        var totalReadThisStream = 0L

                        while (totalReadThisStream < bytesPerStream) {
                            val r = input.read(buf)
                            if (r <= 0) break
                            if (!headerParsed) {
                                val combined = ByteArray(headerAcc.size + r)
                                System.arraycopy(headerAcc, 0, combined, 0, headerAcc.size)
                                System.arraycopy(buf, 0, combined, headerAcc.size, r)
                                val sep = findHeaderEnd(combined)
                                if (sep < 0) {
                                    headerAcc = combined
                                    if (headerAcc.size > 16384) break
                                    continue
                                }
                                val hdrText = String(combined, 0, sep, Charsets.US_ASCII)
                                val status = hdrText.lineSequence().firstOrNull().orEmpty()
                                if (!status.contains(" 200") && !status.contains(" 206")) {
                                    synchronized(errors) { errors.add("${chosenEndpoint.label}: $status") }
                                    break
                                }
                                headerParsed = true
                                val bodyChunk = combined.size - (sep + 4)
                                if (bodyChunk > 0) {
                                    perStreamBytes.addAndGet(idx, bodyChunk.toLong())
                                    totalReadThisStream += bodyChunk
                                }
                            } else {
                                val take = r.toLong().coerceAtMost(bytesPerStream - totalReadThisStream)
                                perStreamBytes.addAndGet(idx, take)
                                totalReadThisStream += take
                            }

                            val now = System.nanoTime()
                            var shouldEmit = false
                            synchronized(emitLock) {
                                if (now - lastEmitNs >= 150_000_000L) {
                                    lastEmitNs = now
                                    shouldEmit = true
                                }
                            }
                            if (shouldEmit) onUpdate(buildSnapshot(done = false))
                        }
                    } catch (e: Exception) {
                        synchronized(errors) { errors.add(e.message ?: "Stream error") }
                    } finally {
                        try { sslSock?.close() } catch (_: Exception) {}
                        try { rawSock?.close() } catch (_: Exception) {}
                    }
                }
            }.awaitAll()
        }

        val totalDownloaded = (0 until count).sumOf { perStreamBytes.get(it) }
        val finalErr = if (totalDownloaded == 0L) errors.firstOrNull() ?: "Speed test failed" else ""
        val finalReport = buildSnapshot(done = true, errorMsg = finalErr)
        onUpdate(finalReport)
        finalReport
    }

    private fun findHeaderEnd(bytes: ByteArray): Int {
        for (i in 0 until bytes.size - 3) {
            if (bytes[i] == 13.toByte() && bytes[i + 1] == 10.toByte() &&
                bytes[i + 2] == 13.toByte() && bytes[i + 3] == 10.toByte()
            ) {
                return i
            }
        }
        return -1
    }

    suspend fun downloadFile(
        rawUrl: String,
        requestedStreams: Int = 4,
        maxMbps: Int = 0,
        wifiNetwork: Network? = null,
        cellularNetwork: Network? = null,
        wifiIface: String = "",
        cellIface: String = "",
        onUpdate: (MultiStreamDownloadReport) -> Unit
    ): MultiStreamDownloadReport = withContext(Dispatchers.IO) {
        val urlStr = rawUrl.trim()
        if (!urlStr.startsWith("http://", true) && !urlStr.startsWith("https://", true)) {
            return@withContext MultiStreamDownloadReport(urlStr, error = "URL must start with http:// or https://")
        }

        val dualLinkActive = wifiNetwork != null && cellularNetwork != null
        val throttle = BandwidthThrottle(maxMbps)
        var contentLen = -1L
        var supportsRanges = false
        var resolvedUrl = urlStr
        var headConn: HttpURLConnection? = null
        try {
            val (c, _) = openBoundWithRedirects(urlStr, "HEAD", null, wifiNetwork ?: cellularNetwork)
            headConn = c
            resolvedUrl = c.url.toString()
            contentLen = headConn.contentLengthLong
            supportsRanges = headConn.getHeaderField("Accept-Ranges")
                ?.contains("bytes", ignoreCase = true) == true
        } catch (_: Exception) {
        } finally {
            headConn?.disconnect()
        }

        val useStreams = if (supportsRanges && contentLen > 256_000L) requestedStreams.coerceIn(2, 8) else 1
        val fileName = resolvedUrl.substringBefore('?').substringAfterLast('/').ifBlank { "oneguard_download.bin" }
        val outDir = context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS) ?: context.filesDir
        outDir.mkdirs()
        val targetFile = File(outDir, fileName)

        val streamLabels = Array(useStreams) { i ->
            when {
                dualLinkActive && useStreams >= 2 -> if (i % 2 == 0) "Wi-Fi" else "5G/4G"
                wifiNetwork != null -> "Wi-Fi"
                cellularNetwork != null -> "5G/4G"
                else -> "Default"
            }
        }
        val perStreamBytes = AtomicLongArray(useStreams)
        val startNs = System.nanoTime()
        var lastEmitNs = 0L
        val emitLock = Any()

        fun snapshot(done: Boolean, err: String = ""): MultiStreamDownloadReport {
            val nowNs = System.nanoTime()
            val elapsedSec = ((nowNs - startNs) / 1_000_000_000.0).coerceAtLeast(0.05)
            val streamList = (0 until useStreams).map { i ->
                val chunkTotal = if (contentLen > 0) contentLen / useStreams else 0L
                val b = perStreamBytes.get(i)
                StreamProgress(i + 1, b, chunkTotal, (b * 8.0) / (elapsedSec * 1_000_000.0), streamLabels[i])
            }
            val wifiMbps = streamList.filter { it.interfaceLabel == "Wi-Fi" }.sumOf { it.mbps }
            val cellMbps = streamList.filter { it.interfaceLabel == "5G/4G" }.sumOf { it.mbps }
            val bonded = dualLinkActive && useStreams >= 2 && wifiMbps > 0.01 && cellMbps > 0.01
            val totalDone = streamList.sumOf { it.downloadedBytes }
            val ok = done && err.isBlank()
            val prog = when {
                ok -> 1f
                done -> 0f
                contentLen > 0 -> (totalDone.toFloat() / contentLen).coerceIn(0f, 0.99f)
                else -> 0f
            }
            val note = when {
                bonded -> "Bonded: Wi-Fi (${wifiIface.ifBlank { "wlan" }}) + 5G/4G (${cellIface.ifBlank { "cell" }})"
                !supportsRanges && dualLinkActive -> "Server doesn't support HTTP Range — single stream only"
                wifiNetwork != null && !dualLinkActive -> "Wi-Fi only (${wifiIface.ifBlank { "wlan" }})"
                cellularNetwork != null && !dualLinkActive -> "5G/4G only (${cellIface.ifBlank { "cell" }})"
                else -> "Default route"
            }
            return MultiStreamDownloadReport(
                url = urlStr,
                running = !done,
                success = ok,
                streamCount = useStreams,
                dualLinkBonded = bonded,
                wifiMbps = wifiMbps,
                cellularMbps = cellMbps,
                rangeSupported = supportsRanges,
                totalBytes = contentLen.coerceAtLeast(totalDone),
                downloadedBytes = totalDone,
                aggregateMbps = (totalDone * 8.0) / (elapsedSec * 1_000_000.0),
                progress = prog,
                savedPath = if (ok) targetFile.absolutePath else "",
                bondingNote = note,
                streams = streamList,
                error = err
            )
        }

        if (useStreams == 1) {
            var conn: HttpURLConnection? = null
            try {
                val (opened, stayedBound) = openBoundWithRedirects(resolvedUrl, "GET", null, wifiNetwork ?: cellularNetwork)
                if (!stayedBound) streamLabels[0] = "Default"
                conn = opened
                if (conn.responseCode !in 200..299) {
                    val fail = snapshot(true, "HTTP ${conn.responseCode}")
                    onUpdate(fail)
                    return@withContext fail
                }
                if (contentLen <= 0) contentLen = conn.contentLengthLong
                val buf = ByteArray(65536)
                FileOutputStream(targetFile).use { fos ->
                    conn.inputStream.use { input ->
                        while (true) {
                            val r = input.read(buf)
                            if (r <= 0) break
                            throttle.acquire(r)
                            fos.write(buf, 0, r)
                            perStreamBytes.addAndGet(0, r.toLong())
                            val now = System.nanoTime()
                            if (now - lastEmitNs >= 150_000_000L) {
                                lastEmitNs = now
                                onUpdate(snapshot(false))
                            }
                        }
                    }
                }
                val ok = snapshot(true)
                onUpdate(ok)
                return@withContext ok
            } catch (e: Exception) {
                val fail = snapshot(true, e.message ?: "Download failed")
                onUpdate(fail)
                return@withContext fail
            } finally {
                conn?.disconnect()
            }
        }

        try {
            val partFile = File(outDir, "$fileName.part")
            RandomAccessFile(partFile, "rw").use { it.setLength(contentLen) }
            val chunkSize = contentLen / useStreams

            val errors = mutableListOf<String>()
            coroutineScope {
                (0 until useStreams).map { idx ->
                    val rangeStart = idx * chunkSize
                    val rangeEnd = if (idx == useStreams - 1) contentLen - 1 else (rangeStart + chunkSize - 1)
                    val boundNet = if (dualLinkActive) {
                        if (idx % 2 == 0) wifiNetwork else cellularNetwork
                    } else wifiNetwork ?: cellularNetwork
                    async(Dispatchers.IO) {
                        var conn: HttpURLConnection? = null
                        try {
                            val (opened, stayedBound) = openBoundWithRedirects(
                                resolvedUrl, "GET", "bytes=$rangeStart-$rangeEnd", boundNet
                            )
                            if (!stayedBound && dualLinkActive) streamLabels[idx] = "Default"
                            conn = opened
                            if (conn.responseCode != HttpURLConnection.HTTP_PARTIAL &&
                                conn.responseCode != HttpURLConnection.HTTP_OK
                            ) {
                                synchronized(errors) { errors.add("Stream ${idx + 1}: HTTP ${conn.responseCode}") }
                                return@async
                            }
                            val buf = ByteArray(65536)
                            var offset = rangeStart
                            RandomAccessFile(partFile, "rw").use { raf ->
                                raf.seek(offset)
                                conn.inputStream.use { input ->
                                    while (true) {
                                        val r = input.read(buf)
                                        if (r <= 0) break
                                        throttle.acquire(r)
                                        raf.write(buf, 0, r)
                                        offset += r
                                        perStreamBytes.addAndGet(idx, r.toLong())
                                        val now = System.nanoTime()
                                        var emit = false
                                        synchronized(emitLock) {
                                            if (now - lastEmitNs >= 150_000_000L) {
                                                lastEmitNs = now
                                                emit = true
                                            }
                                        }
                                        if (emit) onUpdate(snapshot(false))
                                    }
                                }
                            }
                        } catch (e: Exception) {
                            synchronized(errors) { errors.add("Stream ${idx + 1}: ${e.message}") }
                        } finally {
                            conn?.disconnect()
                        }
                    }
                }.awaitAll()
            }

            if (errors.isNotEmpty()) {
                partFile.delete()
                val fail = snapshot(true, errors.first())
                onUpdate(fail)
                return@withContext fail
            }
            if (targetFile.exists()) targetFile.delete()
            partFile.renameTo(targetFile)
            val ok = snapshot(true)
            onUpdate(ok)
            ok
        } catch (e: Exception) {
            val fail = snapshot(true, e.message ?: "Parallel download failed")
            onUpdate(fail)
            fail
        }
    }
}
