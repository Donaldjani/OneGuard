package com.oneguard.netsec.security

import android.content.Context
import android.os.Environment
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.util.concurrent.atomic.AtomicLongArray

data class StreamProgress(
    val streamIndex: Int,
    val downloadedBytes: Long,
    val totalBytes: Long,
    val mbps: Double
)

data class MultiStreamSpeedReport(
    val running: Boolean = false,
    val success: Boolean = false,
    val streamCount: Int = 4,
    val aggregateMbps: Double = 0.0,
    val peakMbps: Double = 0.0,
    val latencyMs: Double = 0.0,
    val totalBytes: Long = 0L,
    val durationMs: Long = 0L,
    val progress: Float = 0f,
    val streams: List<StreamProgress> = emptyList(),
    val error: String = ""
)

data class MultiStreamDownloadReport(
    val url: String,
    val running: Boolean = false,
    val success: Boolean = false,
    val streamCount: Int = 1,
    val rangeSupported: Boolean = false,
    val totalBytes: Long = 0L,
    val downloadedBytes: Long = 0L,
    val aggregateMbps: Double = 0.0,
    val progress: Float = 0f,
    val savedPath: String = "",
    val streams: List<StreamProgress> = emptyList(),
    val error: String = ""
)

/**
 * High-throughput parallel download engine using concurrent HTTPS streams.
 * - Multi-stream speed test saturates 5G NR / Wi-Fi 6 links on OnePlus 11 using 4–8 parallel streams.
 * - Multi-stream file downloader probes Accept-Ranges & splits files into concurrent HTTP Range chunks
 *   with automatic single-stream fallback when a server does not support range requests.
 */
class MultiStreamDownloader(private val context: Context) {

    suspend fun runParallelSpeedTest(
        streamCount: Int = 4,
        bytesPerStream: Int = 4_000_000,
        onUpdate: (MultiStreamSpeedReport) -> Unit
    ): MultiStreamSpeedReport = withContext(Dispatchers.IO) {
        val count = streamCount.coerceIn(1, 8)
        val totalTarget = bytesPerStream.toLong() * count
        onUpdate(MultiStreamSpeedReport(running = true, streamCount = count, progress = 0.02f))

        // Quick TCP handshake latency to Cloudflare edge
        val latStart = System.nanoTime()
        var latencyMs = 0.0
        try {
            Socket().use { s -> s.connect(InetSocketAddress("1.1.1.1", 443), 3000) }
            latencyMs = (System.nanoTime() - latStart) / 1_000_000.0
        } catch (_: Exception) {}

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
                StreamProgress(idx + 1, b, bytesPerStream.toLong(), mbps)
            }
            val sumBytes = streamList.sumOf { it.downloadedBytes }
            val aggMbps = (sumBytes * 8.0) / (elapsedSec * 1_000_000.0)
            if (aggMbps > peakMbps) peakMbps = aggMbps
            val prog = (sumBytes.toFloat() / totalTarget).coerceIn(0f, 1f)
            return MultiStreamSpeedReport(
                running = !done,
                success = done && errorMsg.isBlank() && sumBytes > 0L,
                streamCount = count,
                aggregateMbps = aggMbps,
                peakMbps = peakMbps,
                latencyMs = latencyMs,
                totalBytes = sumBytes,
                durationMs = (nowNs - startNs) / 1_000_000L,
                progress = if (done) 1f else prog,
                streams = streamList,
                error = errorMsg
            )
        }

        val errors = mutableListOf<String>()
        coroutineScope {
            (0 until count).map { idx ->
                async(Dispatchers.IO) {
                    var conn: HttpURLConnection? = null
                    try {
                        val url = URL("https://speed.cloudflare.com/__down?bytes=$bytesPerStream&stream=$idx")
                        conn = (url.openConnection() as HttpURLConnection).apply {
                            connectTimeout = 5000
                            readTimeout = 10000
                            setRequestProperty("User-Agent", "OneGuard-MultiStream/1.1")
                        }
                        if (conn.responseCode !in 200..299) {
                            synchronized(errors) { errors.add("Stream ${idx + 1}: HTTP ${conn.responseCode}") }
                            return@async
                        }
                        val buf = ByteArray(32768)
                        conn.inputStream.use { input ->
                            while (true) {
                                val r = input.read(buf)
                                if (r <= 0) break
                                perStreamBytes.addAndGet(idx, r.toLong())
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
                        }
                    } catch (e: Exception) {
                        synchronized(errors) { errors.add("Stream ${idx + 1}: ${e.message ?: "error"}") }
                    } finally {
                        conn?.disconnect()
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

    suspend fun downloadFile(
        rawUrl: String,
        requestedStreams: Int = 4,
        onUpdate: (MultiStreamDownloadReport) -> Unit
    ): MultiStreamDownloadReport = withContext(Dispatchers.IO) {
        val urlStr = rawUrl.trim()
        if (!urlStr.startsWith("http://", true) && !urlStr.startsWith("https://", true)) {
            return@withContext MultiStreamDownloadReport(urlStr, error = "URL must start with http:// or https://")
        }

        // Probe server with HEAD for Content-Length and Accept-Ranges
        var contentLen = -1L
        var supportsRanges = false
        var headConn: HttpURLConnection? = null
        try {
            headConn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                requestMethod = "HEAD"
                connectTimeout = 6000
                readTimeout = 6000
                instanceFollowRedirects = true
                setRequestProperty("User-Agent", "OneGuard-MultiStream/1.1")
            }
            contentLen = headConn.contentLengthLong
            supportsRanges = headConn.getHeaderField("Accept-Ranges")
                ?.contains("bytes", ignoreCase = true) == true
        } catch (_: Exception) {
            // Fall back to single-stream GET
        } finally {
            headConn?.disconnect()
        }

        val useStreams = if (supportsRanges && contentLen > 256_000L) requestedStreams.coerceIn(2, 8) else 1
        val fileName = urlStr.substringBefore('?').substringAfterLast('/').ifBlank { "oneguard_download.bin" }
        val outDir = context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS) ?: context.filesDir
        outDir.mkdirs()
        val targetFile = File(outDir, fileName)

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
                StreamProgress(i + 1, b, chunkTotal, (b * 8.0) / (elapsedSec * 1_000_000.0))
            }
            val totalDone = streamList.sumOf { it.downloadedBytes }
            val prog = if (contentLen > 0) (totalDone.toFloat() / contentLen).coerceIn(0f, 1f) else 0f
            return MultiStreamDownloadReport(
                url = urlStr,
                running = !done,
                success = done && err.isBlank(),
                streamCount = useStreams,
                rangeSupported = supportsRanges,
                totalBytes = contentLen.coerceAtLeast(totalDone),
                downloadedBytes = totalDone,
                aggregateMbps = (totalDone * 8.0) / (elapsedSec * 1_000_000.0),
                progress = if (done && err.isBlank()) 1f else prog,
                savedPath = if (done && err.isBlank()) targetFile.absolutePath else "",
                streams = streamList,
                error = err
            )
        }

        if (useStreams == 1) {
            var conn: HttpURLConnection? = null
            try {
                conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                    connectTimeout = 7000
                    readTimeout = 15000
                    instanceFollowRedirects = true
                    setRequestProperty("User-Agent", "OneGuard-MultiStream/1.1")
                }
                if (conn.responseCode !in 200..299) {
                    val fail = snapshot(true, "HTTP ${conn.responseCode}")
                    onUpdate(fail)
                    return@withContext fail
                }
                if (contentLen <= 0) contentLen = conn.contentLengthLong
                val buf = ByteArray(32768)
                FileOutputStream(targetFile).use { fos ->
                    conn.inputStream.use { input ->
                        while (true) {
                            val r = input.read(buf)
                            if (r <= 0) break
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

        // Parallel HTTP Range chunk download
        try {
            val partFile = File(outDir, "$fileName.part")
            RandomAccessFile(partFile, "rw").use { it.setLength(contentLen) }
            val chunkSize = contentLen / useStreams

            val errors = mutableListOf<String>()
            coroutineScope {
                (0 until useStreams).map { idx ->
                    val rangeStart = idx * chunkSize
                    val rangeEnd = if (idx == useStreams - 1) contentLen - 1 else (rangeStart + chunkSize - 1)
                    async(Dispatchers.IO) {
                        var conn: HttpURLConnection? = null
                        try {
                            conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
                                connectTimeout = 7000
                                readTimeout = 15000
                                instanceFollowRedirects = true
                                setRequestProperty("Range", "bytes=$rangeStart-$rangeEnd")
                                setRequestProperty("User-Agent", "OneGuard-MultiStream/1.1")
                            }
                            if (conn.responseCode != HttpURLConnection.HTTP_PARTIAL &&
                                conn.responseCode != HttpURLConnection.HTTP_OK
                            ) {
                                synchronized(errors) { errors.add("Stream ${idx + 1}: HTTP ${conn.responseCode}") }
                                return@async
                            }
                            val buf = ByteArray(32768)
                            var offset = rangeStart
                            RandomAccessFile(partFile, "rw").use { raf ->
                                raf.seek(offset)
                                conn.inputStream.use { input ->
                                    while (true) {
                                        val r = input.read(buf)
                                        if (r <= 0) break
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
