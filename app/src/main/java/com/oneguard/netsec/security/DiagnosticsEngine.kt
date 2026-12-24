package com.oneguard.netsec.security

import android.content.Context
import android.net.ConnectivityManager
import android.provider.Settings
import com.oneguard.netsec.data.CertSummary
import com.oneguard.netsec.data.DnsCompareEntry
import com.oneguard.netsec.data.DnsCompareReport
import com.oneguard.netsec.data.DnsResolver
import com.oneguard.netsec.data.HeaderAuditReport
import com.oneguard.netsec.data.HeaderCheckItem
import com.oneguard.netsec.data.PingReport
import com.oneguard.netsec.data.PingSample
import com.oneguard.netsec.data.PublicIpReport
import com.oneguard.netsec.data.RiskLevel
import com.oneguard.netsec.data.SecurityFinding
import com.oneguard.netsec.data.SpeedTestReport
import com.oneguard.netsec.data.TlsInspectionReport
import com.oneguard.netsec.data.TracerouteHop
import com.oneguard.netsec.data.TracerouteReport
import com.oneguard.netsec.data.WhoisReport
import com.oneguard.netsec.util.NetUtils
import com.oneguard.netsec.vpn.DoHClient
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import kotlin.math.abs

class DiagnosticsEngine(private val context: Context) {

    suspend fun inspectTls(rawHost: String, port: Int = 443): TlsInspectionReport =
        withContext(Dispatchers.IO) {
            val host = NetUtils.normalizeDomain(rawHost)
            if (host.isBlank()) {
                return@withContext TlsInspectionReport(
                    host = rawHost,
                    port = port,
                    success = false,
                    error = "Enter a valid hostname (e.g. oneplus.com)"
                )
            }

            // First capture chain & session even if untrusted/expired so we can inspect details
            var capturedChain: Array<X509Certificate> = emptyArray()
            val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
                override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
                    capturedChain = chain
                }
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            })

            var protocol = ""
            var cipher = ""
            var sslSocket: SSLSocket? = null
            try {
                val ctx = SSLContext.getInstance("TLS")
                ctx.init(null, trustAll, null)
                val tcp = Socket()
                tcp.soTimeout = 5000
                tcp.connect(InetSocketAddress(host, port), 4500)
                sslSocket = ctx.socketFactory.createSocket(tcp, host, port, true) as SSLSocket
                sslSocket.sslParameters = SSLParameters().apply {
                    serverNames = listOf(SNIHostName(host))
                }
                sslSocket.startHandshake()
                protocol = sslSocket.session.protocol
                cipher = sslSocket.session.cipherSuite
            } catch (e: Exception) {
                return@withContext TlsInspectionReport(
                    host = host,
                    port = port,
                    success = false,
                    error = e.message ?: "TLS connection failed"
                )
            } finally {
                try { sslSocket?.close() } catch (_: Exception) {}
            }

            // Second quick strict check using Android system trust store & hostname verifier
            var chainTrusted = false
            var hostnameVerified = false
            try {
                val defaultCtx = SSLContext.getDefault()
                val raw = Socket()
                raw.soTimeout = 4000
                raw.connect(InetSocketAddress(host, port), 4000)
                val strictSsl = defaultCtx.socketFactory.createSocket(raw, host, port, true) as SSLSocket
                strictSsl.sslParameters = SSLParameters().apply {
                    serverNames = listOf(SNIHostName(host))
                    endpointIdentificationAlgorithm = "HTTPS"
                }
                strictSsl.startHandshake()
                chainTrusted = true
                hostnameVerified = true
                strictSsl.close()
            } catch (_: Exception) {
                // Keep false; warnings explain details below
            }

            val now = System.currentTimeMillis()
            val summaries = capturedChain.map { cert ->
                val daysLeft = TimeUnit.MILLISECONDS.toDays(cert.notAfter.time - now)
                val sans = try {
                    cert.subjectAlternativeNames?.mapNotNull { entry ->
                        if (entry.size >= 2) entry[1]?.toString() else null
                    } ?: emptyList()
                } catch (_: Exception) {
                    emptyList()
                }
                val digest = MessageDigest.getInstance("SHA-256").digest(cert.encoded)
                val keyInfo = when (val pk = cert.publicKey) {
                    is RSAPublicKey -> "RSA ${pk.modulus.bitLength()} bit"
                    is ECPublicKey -> "EC ${pk.params.order.bitLength()} bit"
                    else -> pk.algorithm
                }
                CertSummary(
                    subject = cert.subjectX500Principal.name,
                    issuer = cert.issuerX500Principal.name,
                    validFrom = cert.notBefore.time,
                    validTo = cert.notAfter.time,
                    daysRemaining = daysLeft,
                    sans = sans.take(12),
                    serialHex = cert.serialNumber.toString(16).uppercase(),
                    sha256Fingerprint = NetUtils.formatBytesHex(digest),
                    signatureAlgorithm = cert.sigAlgName,
                    keyInfo = keyInfo,
                    isSelfSigned = cert.subjectX500Principal == cert.issuerX500Principal
                )
            }

            val warnings = mutableListOf<SecurityFinding>()
            var score = 100

            if (!chainTrusted || !hostnameVerified) {
                score -= 45
                warnings.add(
                    SecurityFinding(
                        title = "Certificate Trust or Hostname Mismatch",
                        description = "Android's trust store rejected this certificate chain or hostname. Possible MitM, misconfiguration, or self-signed cert.",
                        level = RiskLevel.CRITICAL
                    )
                )
            }

            val leaf = summaries.firstOrNull()
            if (leaf != null) {
                when {
                    leaf.daysRemaining < 0 -> {
                        score -= 50
                        warnings.add(SecurityFinding("Certificate Expired", "Expired ${-leaf.daysRemaining} days ago.", RiskLevel.CRITICAL))
                    }
                    leaf.daysRemaining <= 14 -> {
                        score -= 20
                        warnings.add(SecurityFinding("Expiring Soon", "Certificate expires in ${leaf.daysRemaining} days.", RiskLevel.WARNING))
                    }
                }
                if (leaf.signatureAlgorithm.contains("SHA1", true) || leaf.signatureAlgorithm.contains("MD5", true)) {
                    score -= 30
                    warnings.add(SecurityFinding("Weak Signature Algorithm", leaf.signatureAlgorithm, RiskLevel.CRITICAL))
                }
                if (leaf.isSelfSigned) {
                    score -= 25
                    warnings.add(SecurityFinding("Self-Signed Leaf Certificate", "Not issued by a trusted public Certificate Authority.", RiskLevel.WARNING))
                }
            }

            when {
                protocol == "TLSv1.3" -> {
                    warnings.add(SecurityFinding("Modern TLSv1.3 Negotiated", "Strongest widely deployed transport encryption.", RiskLevel.SAFE))
                }
                protocol == "TLSv1.2" -> {
                    score -= 5
                    warnings.add(SecurityFinding("TLSv1.2 Negotiated", "Secure standard; TLSv1.3 is recommended where supported.", RiskLevel.INFO))
                }
                else -> {
                    score -= 40
                    warnings.add(SecurityFinding("Deprecated Protocol ($protocol)", "Outdated TLS versions are vulnerable to downgrade attacks.", RiskLevel.CRITICAL))
                }
            }

            val grade = when {
                score >= 95 -> "A+"
                score >= 85 -> "A"
                score >= 70 -> "B"
                score >= 55 -> "C"
                score >= 40 -> "D"
                else -> "F"
            }

            TlsInspectionReport(
                host = host,
                port = port,
                success = true,
                protocol = protocol,
                cipherSuite = cipher,
                hostnameVerified = hostnameVerified,
                chainTrusted = chainTrusted,
                grade = grade,
                certificates = summaries,
                warnings = warnings
            )
        }

    suspend fun runPing(
        rawHost: String,
        count: Int = 6,
        onUpdate: (PingReport) -> Unit
    ): PingReport = withContext(Dispatchers.IO) {
        val host = NetUtils.normalizeDomain(rawHost)
        val samples = mutableListOf<PingSample>()

        fun computeReport(): PingReport {
            val ok = samples.filter { it.success }.map { it.rttMs }
            val loss = if (samples.isNotEmpty()) {
                ((samples.size - ok.size).toDouble() / samples.size) * 100.0
            } else 0.0
            val jitter = if (ok.size > 1) ok.zipWithNext { a, b -> abs(b - a) }.average() else 0.0
            return PingReport(
                host = host,
                samples = samples.toList(),
                transmitted = samples.size,
                received = ok.size,
                lossPercent = loss,
                minMs = ok.minOrNull() ?: 0.0,
                avgMs = if (ok.isNotEmpty()) ok.average() else 0.0,
                maxMs = ok.maxOrNull() ?: 0.0,
                jitterMs = jitter
            )
        }

        for (seq in 1..count) {
            val sample = singleIcmpOrTcpPing(host, seq)
            samples.add(sample)
            onUpdate(computeReport())
            if (seq < count) {
                try { Thread.sleep(300) } catch (_: InterruptedException) { break }
            }
        }
        computeReport()
    }

    private fun singleIcmpOrTcpPing(host: String, seq: Int): PingSample {
        // Try Android /system/bin/ping first
        try {
            val proc = ProcessBuilder("/system/bin/ping", "-c", "1", "-W", "2", host)
                .redirectErrorStream(true)
                .start()
            val output = BufferedReader(InputStreamReader(proc.inputStream)).readText()
            val exit = proc.waitFor()
            if (exit == 0) {
                val regex = Regex("time=([0-9.]+)\\s*ms")
                val match = regex.find(output)
                if (match != null) {
                    return PingSample(seq, true, match.groupValues[1].toDouble(), "ICMP")
                }
            }
        } catch (_: Exception) {
            // Fall through to TCP RTT probe
        }

        // Fallback: TCP connect timing to port 443 or 80
        for (port in intArrayOf(443, 80)) {
            val start = System.nanoTime()
            try {
                Socket().use { s ->
                    s.connect(InetSocketAddress(host, port), 2000)
                }
                val rtt = (System.nanoTime() - start) / 1_000_000.0
                return PingSample(seq, true, rtt, "TCP/$port")
            } catch (_: Exception) {}
        }
        return PingSample(seq, false, 0.0, "Timeout")
    }

    suspend fun compareDns(rawDomain: String): DnsCompareReport = withContext(Dispatchers.IO) {
        val domain = NetUtils.normalizeDomain(rawDomain)
        val entries = mutableListOf<DnsCompareEntry>()

        // 1. System DNS
        val sysStart = System.currentTimeMillis()
        try {
            val ips = InetAddress.getAllByName(domain)
                .filterIsInstance<Inet4Address>()
                .mapNotNull { it.hostAddress }
                .distinct()
            entries.add(
                DnsCompareEntry("System DNS", "OS Resolver", ips, System.currentTimeMillis() - sysStart)
            )
        } catch (e: Exception) {
            entries.add(
                DnsCompareEntry("System DNS", "OS Resolver", emptyList(), System.currentTimeMillis() - sysStart, e.message ?: "Failed")
            )
        }

        // 2. Cloudflare DoH
        val (cfIps, cfMs) = DoHClient.queryDohJson(DnsResolver.CLOUDFLARE, domain, "A")
        entries.add(
            DnsCompareEntry(
                "Cloudflare",
                "DoH (1.1.1.1)",
                cfIps.distinct(),
                cfMs,
                if (cfIps.isEmpty()) "No response" else ""
            )
        )

        // 3. Quad9 DoH
        val (q9Ips, q9Ms) = DoHClient.queryDohJson(DnsResolver.QUAD9, domain, "A")
        entries.add(
            DnsCompareEntry(
                "Quad9",
                "DoH (9.9.9.9)",
                q9Ips.distinct(),
                q9Ms,
                if (q9Ips.isEmpty()) "No response" else ""
            )
        )

        val sysSet = entries[0].answers.toSet()
        val cfSet = entries[1].answers.toSet()
        val q9Set = entries[2].answers.toSet()

        val consistent: Boolean
        val summary: String
        when {
            sysSet.isEmpty() && (cfSet.isNotEmpty() || q9Set.isNotEmpty()) -> {
                consistent = false
                summary = "System DNS failed or blocked this domain while DoH resolved it — possible DNS filtering."
            }
            sysSet.isNotEmpty() && cfSet.isNotEmpty() && sysSet.intersect(cfSet).isEmpty() &&
                sysSet.map { it.substringBeforeLast('.') }.intersect(cfSet.map { it.substringBeforeLast('.') }.toSet()).isEmpty() -> {
                consistent = false
                summary = "System DNS returned different IP blocks than Cloudflare DoH — possible hijacking or geo-CDN difference."
            }
            else -> {
                consistent = true
                summary = "System DNS and encrypted DoH resolvers appear consistent."
            }
        }

        DnsCompareReport(domain, entries, consistent, summary)
    }

    suspend fun checkPublicIpAndLeak(): PublicIpReport = withContext(Dispatchers.IO) {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val dnsServers = cm.activeNetwork?.let { cm.getLinkProperties(it) }
            ?.dnsServers?.mapNotNull { it.hostAddress } ?: emptyList()
        val privateDnsMode = try {
            Settings.Global.getString(context.contentResolver, "private_dns_mode") ?: "opportunistic"
        } catch (_: Exception) {
            "unknown"
        }

        val (leakLevel, leakSummary) = when {
            privateDnsMode == "hostname" ->
                RiskLevel.SAFE to "Private DNS-over-TLS is enforced by ColorOS."
            dnsServers.any { it == "10.111.222.2" } ->
                RiskLevel.SAFE to "OneGuard local VPN tunnel is intercepting and encrypting DNS."
            dnsServers.any { NetUtils.isPrivateIpv4(it) } ->
                RiskLevel.WARNING to "DNS points to your local router (${dnsServers.firstOrNull { NetUtils.isPrivateIpv4(it) }}); ISP may see unencrypted queries."
            else ->
                RiskLevel.INFO to "Using external DNS servers: ${dnsServers.joinToString().ifEmpty { "None reported" }}."
        }

        var conn: HttpURLConnection? = null
        try {
            val url = URL("https://ipwho.is/")
            conn = (url.openConnection() as HttpURLConnection).apply {
                connectTimeout = 5000
                readTimeout = 5000
                setRequestProperty("User-Agent", "OneGuard/1.0")
            }
            val body = conn.inputStream.bufferedReader().readText()
            val obj = JSONObject(body)
            if (obj.optBoolean("success", true)) {
                val connection = obj.optJSONObject("connection")
                return@withContext PublicIpReport(
                    success = true,
                    ip = obj.optString("ip"),
                    country = obj.optString("country"),
                    region = obj.optString("region"),
                    city = obj.optString("city"),
                    isp = connection?.optString("isp") ?: obj.optString("isp"),
                    asn = connection?.optInt("asn")?.takeIf { it > 0 }?.let { "AS$it" } ?: "",
                    systemDns = dnsServers,
                    privateDnsMode = privateDnsMode,
                    leakSummary = leakSummary,
                    leakLevel = leakLevel
                )
            }
        } catch (_: Exception) {
            // Try plain ipify fallback
        } finally {
            conn?.disconnect()
        }

        try {
            val ip = URL("https://api.ipify.org").readText().trim()
            PublicIpReport(
                success = true,
                ip = ip,
                systemDns = dnsServers,
                privateDnsMode = privateDnsMode,
                leakSummary = leakSummary,
                leakLevel = leakLevel
            )
        } catch (e: Exception) {
            PublicIpReport(
                success = false,
                systemDns = dnsServers,
                privateDnsMode = privateDnsMode,
                leakSummary = leakSummary,
                leakLevel = leakLevel,
                error = e.message ?: "Unable to fetch public IP (offline?)"
            )
        }
    }

    suspend fun auditHttpHeaders(rawUrl: String): HeaderAuditReport = withContext(Dispatchers.IO) {
        val target = when {
            rawUrl.startsWith("http://", true) || rawUrl.startsWith("https://", true) -> rawUrl.trim()
            else -> "https://${rawUrl.trim()}"
        }
        var conn: HttpURLConnection? = null
        try {
            conn = (URL(target).openConnection() as HttpURLConnection).apply {
                connectTimeout = 5000
                readTimeout = 5000
                instanceFollowRedirects = true
                requestMethod = "GET"
                setRequestProperty("User-Agent", "OneGuard-HeaderAudit/1.0")
            }
            val code = conn.responseCode
            val finalUrl = conn.url.toString()

            fun hdr(name: String): String? = conn.headerFields.entries
                .firstOrNull { it.key.equals(name, ignoreCase = true) }
                ?.value?.firstOrNull()

            val hsts = hdr("Strict-Transport-Security")
            val csp = hdr("Content-Security-Policy")
            val xfo = hdr("X-Frame-Options")
            val xcto = hdr("X-Content-Type-Options")
            val refPolicy = hdr("Referrer-Policy")
            val permPolicy = hdr("Permissions-Policy")

            var score = 0
            val items = listOf(
                HeaderCheckItem(
                    "Strict-Transport-Security",
                    hsts,
                    if (hsts != null) { score += 25; RiskLevel.SAFE } else RiskLevel.WARNING,
                    if (hsts != null) "Forces HTTPS connections." else "Missing HSTS — vulnerable to SSL stripping."
                ),
                HeaderCheckItem(
                    "Content-Security-Policy",
                    csp,
                    if (csp != null) { score += 25; RiskLevel.SAFE } else RiskLevel.WARNING,
                    if (csp != null) "Helps prevent XSS and injection." else "Missing CSP header."
                ),
                HeaderCheckItem(
                    "X-Frame-Options",
                    xfo,
                    if (xfo != null) { score += 15; RiskLevel.SAFE } else RiskLevel.INFO,
                    if (xfo != null) "Protects against clickjacking." else "Consider setting DENY or SAMEORIGIN."
                ),
                HeaderCheckItem(
                    "X-Content-Type-Options",
                    xcto,
                    if (xcto.equals("nosniff", true)) { score += 15; RiskLevel.SAFE } else RiskLevel.INFO,
                    if (xcto.equals("nosniff", true)) "Blocks MIME-type sniffing." else "Recommended value: nosniff."
                ),
                HeaderCheckItem(
                    "Referrer-Policy",
                    refPolicy,
                    if (refPolicy != null) { score += 10; RiskLevel.SAFE } else RiskLevel.INFO,
                    if (refPolicy != null) "Controls referrer URL leakage." else "Not set."
                ),
                HeaderCheckItem(
                    "Permissions-Policy",
                    permPolicy,
                    if (permPolicy != null) { score += 10; RiskLevel.SAFE } else RiskLevel.INFO,
                    if (permPolicy != null) "Restricts browser APIs (camera/mic/geo)." else "Not set."
                )
            )
            HeaderAuditReport(target, code, finalUrl, items, score)
        } catch (e: Exception) {
            HeaderAuditReport(target, error = e.message ?: "Request failed")
        } finally {
            if (conn is HttpsURLConnection || conn != null) conn.disconnect()
        }
    }

    /**
     * Non-root hop-by-hop traceroute using /system/bin/ping with incrementing TTL.
     */
    suspend fun runTraceroute(
        rawHost: String,
        maxHops: Int = 14,
        onUpdate: (TracerouteReport) -> Unit
    ): TracerouteReport = withContext(Dispatchers.IO) {
        val host = NetUtils.normalizeDomain(rawHost)
        val targetIp = try {
            InetAddress.getByName(host).hostAddress
        } catch (e: Exception) {
            return@withContext TracerouteReport(host, error = "Cannot resolve host: ${e.message}")
        }
        val hops = mutableListOf<TracerouteHop>()
        val ipRegex = Regex("from\\s+([0-9.]+)")
        val rttRegex = Regex("time=([0-9.]+)\\s*ms")

        for (ttl in 1..maxHops) {
            val start = System.nanoTime()
            var hopIp = "*"
            var rtt: Double? = null
            var reached = false
            try {
                val proc = ProcessBuilder("/system/bin/ping", "-c", "1", "-t", "$ttl", "-W", "2", host)
                    .redirectErrorStream(true)
                    .start()
                val out = BufferedReader(InputStreamReader(proc.inputStream)).readText()
                val exit = proc.waitFor()
                val elapsed = (System.nanoTime() - start) / 1_000_000.0
                val ipMatch = ipRegex.find(out)
                if (ipMatch != null) {
                    hopIp = ipMatch.groupValues[1]
                    rtt = rttRegex.find(out)?.groupValues?.get(1)?.toDoubleOrNull() ?: elapsed
                    if (exit == 0 || hopIp == targetIp) {
                        reached = true
                    }
                }
            } catch (_: Exception) {
                hopIp = "*"
            }
            hops.add(TracerouteHop(ttl, hopIp, rtt, reached))
            onUpdate(TracerouteReport(host, hops.toList(), completed = reached || ttl == maxHops))
            if (reached) break
        }
        TracerouteReport(host, hops.toList(), completed = true)
    }

    /**
     * Lightweight real HTTPS download throughput & latency test via Cloudflare Edge.
     */
    suspend fun runSpeedTest(
        bytesTarget: Int = 5_000_000,
        onUpdate: (SpeedTestReport) -> Unit
    ): SpeedTestReport = withContext(Dispatchers.IO) {
        onUpdate(SpeedTestReport(running = true, progress = 0.05f))
        // 1. Measure latency
        val latStart = System.nanoTime()
        var latencyMs = 0.0
        try {
            Socket().use { s -> s.connect(InetSocketAddress("1.1.1.1", 443), 3000) }
            latencyMs = (System.nanoTime() - latStart) / 1_000_000.0
        } catch (_: Exception) {}

        var conn: HttpURLConnection? = null
        try {
            val url = URL("https://speed.cloudflare.com/__down?bytes=$bytesTarget")
            conn = (url.openConnection() as HttpURLConnection).apply {
                connectTimeout = 5000
                readTimeout = 10000
                setRequestProperty("User-Agent", "OneGuard-SpeedTest/1.1")
            }
            if (conn.responseCode !in 200..299) {
                val fail = SpeedTestReport(running = false, success = false, latencyMs = latencyMs, error = "HTTP ${conn.responseCode}")
                onUpdate(fail)
                return@withContext fail
            }

            val buf = ByteArray(16384)
            var total = 0L
            val startNs = System.nanoTime()
            var lastEmit = 0L
            conn.inputStream.use { stream ->
                while (true) {
                    val read = stream.read(buf)
                    if (read <= 0) break
                    total += read
                    val now = System.nanoTime()
                    if (now - lastEmit > 150_000_000L) {
                        val elapsedSec = ((now - startNs) / 1_000_000_000.0).coerceAtLeast(0.05)
                        val mbps = (total * 8.0) / (elapsedSec * 1_000_000.0)
                        onUpdate(
                            SpeedTestReport(
                                running = true,
                                downloadMbps = mbps,
                                latencyMs = latencyMs,
                                bytesDownloaded = total,
                                durationMs = (now - startNs) / 1_000_000L,
                                progress = (total.toFloat() / bytesTarget).coerceIn(0.05f, 0.99f)
                            )
                        )
                        lastEmit = now
                    }
                }
            }
            val elapsedMs = ((System.nanoTime() - startNs) / 1_000_000L).coerceAtLeast(1L)
            val finalMbps = (total * 8.0) / ((elapsedMs / 1000.0) * 1_000_000.0)
            val done = SpeedTestReport(
                running = false,
                success = true,
                downloadMbps = finalMbps,
                latencyMs = latencyMs,
                bytesDownloaded = total,
                durationMs = elapsedMs,
                progress = 1f
            )
            onUpdate(done)
            done
        } catch (e: Exception) {
            val fail = SpeedTestReport(running = false, success = false, latencyMs = latencyMs, error = e.message ?: "Speed test failed")
            onUpdate(fail)
            fail
        } finally {
            conn?.disconnect()
        }
    }

    /**
     * Domain WHOIS lookup via standardized RDAP HTTPS JSON API (no raw port-43 socket issues).
     */
    suspend fun lookupWhoisRdap(rawDomain: String): WhoisReport = withContext(Dispatchers.IO) {
        val domain = NetUtils.normalizeDomain(rawDomain)
        if (domain.isBlank() || !domain.contains('.')) {
            return@withContext WhoisReport(rawDomain, false, error = "Enter a valid domain (e.g. oneplus.com)")
        }
        var conn: HttpURLConnection? = null
        try {
            val url = URL("https://rdap.org/domain/$domain")
            conn = (url.openConnection() as HttpURLConnection).apply {
                connectTimeout = 6000
                readTimeout = 6000
                setRequestProperty("Accept", "application/rdap+json, application/json")
                setRequestProperty("User-Agent", "OneGuard/1.1")
            }
            if (conn.responseCode !in 200..299) {
                return@withContext WhoisReport(domain, false, error = "RDAP returned HTTP ${conn.responseCode}")
            }
            val obj = JSONObject(conn.inputStream.bufferedReader().readText())

            var registrar = ""
            obj.optJSONArray("entities")?.let { ents ->
                for (i in 0 until ents.length()) {
                    val e = ents.optJSONObject(i) ?: continue
                    val roles = e.optJSONArray("roles")
                    val isReg = roles != null && (0 until roles.length()).any { roles.optString(it) == "registrar" }
                    if (isReg) {
                        val vcard = e.optJSONArray("vcardArray")?.optJSONArray(1)
                        if (vcard != null) {
                            for (j in 0 until vcard.length()) {
                                val row = vcard.optJSONArray(j)
                                if (row?.optString(0) == "fn") {
                                    registrar = row.optString(3)
                                    break
                                }
                            }
                        }
                    }
                }
            }

            var created = ""
            var updated = ""
            var expires = ""
            obj.optJSONArray("events")?.let { evts ->
                for (i in 0 until evts.length()) {
                    val ev = evts.optJSONObject(i) ?: continue
                    val date = ev.optString("eventDate").take(10)
                    when (ev.optString("eventAction")) {
                        "registration" -> created = date
                        "last changed" -> updated = date
                        "expiration" -> expires = date
                    }
                }
            }

            val statuses = mutableListOf<String>()
            obj.optJSONArray("status")?.let { st ->
                for (i in 0 until st.length()) statuses.add(st.optString(i))
            }

            val nameservers = mutableListOf<String>()
            obj.optJSONArray("nameservers")?.let { ns ->
                for (i in 0 until ns.length()) {
                    ns.optJSONObject(i)?.optString("ldhName")?.takeIf { it.isNotBlank() }?.let { nameservers.add(it) }
                }
            }

            WhoisReport(
                query = domain,
                success = true,
                registrar = registrar.ifBlank { "Unknown" },
                status = statuses.take(5),
                created = created,
                updated = updated,
                expires = expires,
                nameservers = nameservers.take(6)
            )
        } catch (e: Exception) {
            WhoisReport(domain, false, error = e.message ?: "RDAP lookup failed")
        } finally {
            conn?.disconnect()
        }
    }
}
