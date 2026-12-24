package com.oneguard.netsec.security

import com.oneguard.netsec.data.BlocklistEngine
import com.oneguard.netsec.data.PhishingScanReport
import com.oneguard.netsec.data.RiskLevel
import com.oneguard.netsec.data.SecurityFinding
import com.oneguard.netsec.util.NetUtils
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.URL

/**
 * Offline + optional live redirect phishing, scam, and homograph link analyzer.
 * Powers the Android "Scan with OneGuard" Share-sheet target.
 */
object PhishingScanner {

    private val SUSPICIOUS_TLDS = setOf(
        "xyz", "top", "click", "loan", "icu", "gq", "tk", "ml", "cf", "ga", "zip", "mov", "buzz", "rest", "sbs", "cfd"
    )

    private val BRAND_LOOKALIKES = listOf(
        "paypa1", "g00gle", "amaz0n", "faceb00k", "instagrarn", "rnicrosoft", "app1e",
        "ph0nepe", "paytrn", "hdffc", "icic1", "sb1-", "sbi-kyc", "kyc-update",
        "upi-reward", "cashback-claim", "electricity-bill", "parcel-customs", "netf1ix"
    )

    private val SHORTENERS = setOf(
        "bit.ly", "tinyurl.com", "t.co", "is.gd", "rb.gy", "cutt.ly", "shorturl.at", "ow.ly", "goo.gl"
    )

    suspend fun scanLink(
        rawText: String,
        blocklistEngine: BlocklistEngine,
        followRedirects: Boolean = true
    ): PhishingScanReport = withContext(Dispatchers.IO) {
        val urlRegex = Regex("https?://[^\\s\"'<>]+", RegexOption.IGNORE_CASE)
        val extracted = urlRegex.find(rawText)?.value ?: rawText.trim()
        val normalizedUrl = when {
            extracted.startsWith("http://", true) || extracted.startsWith("https://", true) -> extracted
            else -> "https://$extracted"
        }
        val host = NetUtils.normalizeDomain(normalizedUrl)
        val findings = mutableListOf<SecurityFinding>()
        var risk = 0

        if (host.isBlank() || !host.contains('.')) {
            return@withContext PhishingScanReport(
                inputUrl = rawText.take(160),
                host = host,
                riskScore = 0,
                level = RiskLevel.INFO,
                verdict = "No valid URL found in text.",
                findings = emptyList()
            )
        }

        // 1. Blocklist check
        val blockDecision = blocklistEngine.evaluate(host)
        if (blockDecision.blocked) {
            risk += 60
            findings.add(SecurityFinding("Blocked Domain Match", blockDecision.reason, RiskLevel.CRITICAL, "Do not open this link."))
        }

        // 2. Unencrypted HTTP
        if (normalizedUrl.startsWith("http://", true)) {
            risk += 20
            findings.add(SecurityFinding("Unencrypted HTTP Link", "Traffic can be intercepted or tampered with on Wi-Fi.", RiskLevel.WARNING))
        }

        // 3. Punycode / Homograph IDN spoof
        if (host.contains("xn--")) {
            risk += 45
            findings.add(SecurityFinding("Punycode / Homograph Domain", "Uses international lookalike characters often used in phishing.", RiskLevel.CRITICAL))
        }

        // 4. Raw IP address URL
        if (NetUtils.ipv4StringToInt(host) != null) {
            risk += 40
            findings.add(SecurityFinding("Raw IP Link", "Legitimate banks and apps rarely send raw IP links.", RiskLevel.CRITICAL))
        }

        // 5. Suspicious TLD
        val tld = host.substringAfterLast('.')
        if (tld in SUSPICIOUS_TLDS) {
            risk += 25
            findings.add(SecurityFinding("High-Risk TLD (.$tld)", "Commonly abused for short-lived scam & phishing campaigns.", RiskLevel.WARNING))
        }

        // 6. Brand lookalike / scam keywords
        val lower = normalizedUrl.lowercase()
        val matched = BRAND_LOOKALIKES.firstOrNull { it in lower }
        if (matched != null) {
            risk += 50
            findings.add(SecurityFinding("Impersonation / Scam Keyword", "Contains suspicious pattern \"$matched\".", RiskLevel.CRITICAL))
        }

        // 7. Excessive subdomains
        if (host.count { it == '.' } >= 4) {
            risk += 20
            findings.add(SecurityFinding("Deeply Nested Subdomain", "Scammers disguise fake hosts behind long subdomains.", RiskLevel.WARNING))
        }

        // 8. URL Shortener warning
        if (host in SHORTENERS) {
            risk += 15
            findings.add(SecurityFinding("Shortened URL ($host)", "Hides the true destination domain until expanded.", RiskLevel.INFO))
        }

        // 9. Optional safe HEAD redirect check
        var finalUrl = ""
        if (followRedirects) {
            var conn: HttpURLConnection? = null
            try {
                conn = (URL(normalizedUrl).openConnection() as HttpURLConnection).apply {
                    requestMethod = "HEAD"
                    instanceFollowRedirects = true
                    connectTimeout = 4000
                    readTimeout = 4000
                    setRequestProperty("User-Agent", "OneGuard-LinkGuard/1.3")
                }
                conn.connect()
                finalUrl = conn.url.toString()
                val finalHost = NetUtils.normalizeDomain(finalUrl)
                if (finalHost != host && finalHost.isNotBlank()) {
                    findings.add(SecurityFinding("Redirects to $finalHost", "Link forwards away from $host.", RiskLevel.INFO))
                    val redirDecision = blocklistEngine.evaluate(finalHost)
                    if (redirDecision.blocked) {
                        risk += 60
                        findings.add(SecurityFinding("Redirect Destination Blocked", redirDecision.reason, RiskLevel.CRITICAL))
                    }
                }
            } catch (_: Exception) {
                // Offline or HEAD blocked; keep static risk score
            } finally {
                conn?.disconnect()
            }
        }

        val score = risk.coerceIn(0, 100)
        val (level, verdict) = when {
            score >= 60 -> RiskLevel.CRITICAL to "HIGH RISK — Likely Phishing / Malicious"
            score >= 30 -> RiskLevel.WARNING to "CAUTION — Suspicious Indicators Found"
            else -> RiskLevel.SAFE to "LOW RISK — No obvious scam flags"
        }

        if (findings.isEmpty()) {
            findings.add(SecurityFinding("Clean URL Structure", "No blocklist hit, homograph, raw IP, or scam keywords detected.", RiskLevel.SAFE))
        }

        PhishingScanReport(normalizedUrl, host, score, level, verdict, findings, finalUrl)
    }
}
