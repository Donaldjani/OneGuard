package com.oneguard.netsec.security

import com.oneguard.netsec.data.AdaptiveModelStats
import com.oneguard.netsec.data.AdaptiveSensitivity
import com.oneguard.netsec.data.DomainRiskEvaluation
import com.oneguard.netsec.data.RiskLevel
import com.oneguard.netsec.util.NetUtils
import kotlin.math.ln

/**
 * Fully local, zero-telemetry Adaptive On-Device Threat Learning Engine.
 * - Online perceptron/feature-weight model trained continuously from user feedback
 *   (Safe vs Threat) and live DNS block/allow history.
 * - Tracks hourly DNS query velocity baseline per phone to adapt anomaly sensitivity.
 * - Persists compact JSON state on-device; supports export and clean reset.
 */
class AdaptiveThreatEngine(initialJson: String? = null) {

    private val lock = Any()
    private val tokenWeights = HashMap<String, Double>()
    private val hourlyCounts = ArrayList<Int>()
    private var safeSamples = 0
    private var threatSamples = 0
    private var lastTrainedAtMs = 0L

    private val seedWeights = mapOf(
        "ads" to 0.45,
        "adservice" to 0.70,
        "track" to 0.60,
        "tracker" to 0.70,
        "pixel" to 0.55,
        "telemetry" to 0.65,
        "analytics" to 0.50,
        "metrics" to 0.45,
        "beacon" to 0.55,
        "kyc" to 0.65,
        "reward" to 0.55,
        "cashback" to 0.45,
        "login" to 0.35,
        "verify" to 0.40,
        "secure" to 0.25,
        "update" to 0.20,
        "free" to 0.25,
        "claim" to 0.50,
        "parcel" to 0.40,
        "customs" to 0.45,
        "electricity" to 0.45,
        "upi" to 0.30,
        "bank" to -0.25,
        "gov" to -0.55,
        "nic" to -0.50,
        "edu" to -0.45
    )

    private val riskyTlds = setOf(
        "xyz", "top", "click", "loan", "icu", "gq", "tk", "ml", "cf", "ga", "zip", "mov", "buzz", "rest", "sbs", "cfd"
    )

    init {
        if (!initialJson.isNullOrBlank()) {
            loadFromJson(initialJson)
        } else {
            resetUnlocked()
        }
    }

    fun evaluateDomain(
        rawInput: String,
        sensitivity: AdaptiveSensitivity = AdaptiveSensitivity.BALANCED
    ): DomainRiskEvaluation {
        val domain = NetUtils.normalizeDomain(rawInput)
        if (domain.isBlank() || !domain.contains('.')) {
            return DomainRiskEvaluation(domain, 0, RiskLevel.INFO, 0.0, emptyList(), listOf("Enter a valid domain"))
        }

        val labels = domain.split('.').filter { it.isNotBlank() }
        val tld = labels.lastOrNull().orEmpty()
        val mainLabel = labels.dropLast(1).maxByOrNull { it.length }.orEmpty()
        val entropy = shannonEntropy(mainLabel)
        val digitRatio = if (mainLabel.isEmpty()) 0.0 else mainLabel.count { it.isDigit() }.toDouble() / mainLabel.length
        val hyphens = domain.count { it == '-' }
        val depth = (labels.size - 2).coerceAtLeast(0)
        val tokens = tokenizeDomain(domain)

        var rawScore = 0.0
        val breakdown = mutableListOf<String>()
        val matched = mutableListOf<String>()

        if (domain.contains("xn--")) {
            rawScore += 42.0
            breakdown += "+42 Punycode / IDN lookalike"
        }
        if (tld in riskyTlds) {
            rawScore += 22.0
            breakdown += "+22 High-risk TLD (.$tld)"
        }
        if (entropy >= 3.55 && mainLabel.length >= 10) {
            val pts = ((entropy - 3.2) * 28.0).coerceAtMost(32.0)
            rawScore += pts
            breakdown += "+${pts.toInt()} High label entropy (${"%.2f".format(entropy)})"
        }
        if (digitRatio >= 0.35 && mainLabel.length >= 6) {
            rawScore += 18.0
            breakdown += "+18 High digit ratio (${(digitRatio * 100).toInt()}%)"
        }
        if (hyphens >= 2) {
            rawScore += 12.0
            breakdown += "+12 Hyphenated host ($hyphens hyphens)"
        }
        if (depth >= 3) {
            rawScore += 14.0
            breakdown += "+14 Deep subdomain nesting ($depth levels)"
        }

        synchronized(lock) {
            for (tok in tokens) {
                val w = tokenWeights[tok] ?: continue
                if (kotlin.math.abs(w) < 0.05) continue
                val pts = (w * 34.0).coerceIn(-35.0, 45.0)
                rawScore += pts
                matched += tok
                val sign = if (pts >= 0) "+" else ""
                breakdown += "$sign${pts.toInt()} Learned token \"$tok\""
            }
        }

        val finalScore = (rawScore * sensitivity.multiplier).toInt().coerceIn(0, 100)
        val level = when {
            finalScore >= 60 -> RiskLevel.CRITICAL
            finalScore >= 30 -> RiskLevel.WARNING
            finalScore > 10 -> RiskLevel.INFO
            else -> RiskLevel.SAFE
        }
        if (breakdown.isEmpty()) breakdown += "No elevated risk features detected"

        return DomainRiskEvaluation(
            domain = domain,
            score = finalScore,
            level = level,
            entropy = entropy,
            matchedTokens = matched.distinct(),
            breakdown = breakdown
        )
    }

    fun trainSample(rawDomain: String, isThreat: Boolean, learningRate: Double = 0.35) {
        val domain = NetUtils.normalizeDomain(rawDomain)
        if (domain.isBlank() || !domain.contains('.')) return
        val tokens = tokenizeDomain(domain)
        val delta = if (isThreat) learningRate else -learningRate
        synchronized(lock) {
            for (tok in tokens) {
                if (tok.length < 3) continue
                val current = tokenWeights[tok] ?: 0.0
                tokenWeights[tok] = (current + delta).coerceIn(-2.5, 2.5)
            }
            if (isThreat) threatSamples++ else safeSamples++
            lastTrainedAtMs = System.currentTimeMillis()
        }
    }

    fun batchTrain(
        blockedDomains: Collection<String>,
        allowedDomains: Collection<String>,
        hourlyQueryCount: Int? = null
    ): AdaptiveModelStats {
        blockedDomains.take(200).forEach { trainSample(it, isThreat = true, learningRate = 0.14) }
        allowedDomains.take(200).forEach { trainSample(it, isThreat = false, learningRate = 0.10) }
        if (hourlyQueryCount != null && hourlyQueryCount >= 0) {
            synchronized(lock) {
                hourlyCounts.add(hourlyQueryCount)
                if (hourlyCounts.size > 168) hourlyCounts.removeAt(0) // keep 7 days of hourly baseline
            }
        }
        synchronized(lock) { lastTrainedAtMs = System.currentTimeMillis() }
        return getStats()
    }

    fun isVelocityAnomalous(currentHourlyCount: Int, sensitivity: AdaptiveSensitivity): Boolean {
        val avg = synchronized(lock) {
            if (hourlyCounts.size < 3) return false
            hourlyCounts.average()
        }
        val factor = when (sensitivity) {
            AdaptiveSensitivity.CONSERVATIVE -> 3.5
            AdaptiveSensitivity.BALANCED -> 2.6
            AdaptiveSensitivity.STRICT -> 2.0
            AdaptiveSensitivity.PARANOID -> 1.6
        }
        return currentHourlyCount > (avg * factor).coerceAtLeast(40.0)
    }

    fun getStats(): AdaptiveModelStats = synchronized(lock) {
        val sortedThreat = tokenWeights.entries
            .filter { it.value >= 0.25 }
            .sortedByDescending { it.value }
            .take(8)
            .map { it.key to it.value }
        val sortedSafe = tokenWeights.entries
            .filter { it.value <= -0.20 }
            .sortedBy { it.value }
            .take(8)
            .map { it.key to it.value }
        AdaptiveModelStats(
            safeSamples = safeSamples,
            threatSamples = threatSamples,
            learnedTokensCount = tokenWeights.size,
            baselineHoursObserved = hourlyCounts.size,
            lastTrainedAtMs = lastTrainedAtMs,
            avgHourlyQueries = if (hourlyCounts.isEmpty()) 0.0 else hourlyCounts.average(),
            topThreatTokens = sortedThreat,
            topSafeTokens = sortedSafe
        )
    }

    fun exportJson(): String = synchronized(lock) {
        val sb = StringBuilder()
        sb.append("{\"version\":1")
        sb.append(",\"safeSamples\":").append(safeSamples)
        sb.append(",\"threatSamples\":").append(threatSamples)
        sb.append(",\"lastTrainedAtMs\":").append(lastTrainedAtMs)
        sb.append(",\"weights\":{")
        var firstW = true
        tokenWeights.forEach { (k, v) ->
            if (!firstW) sb.append(',')
            firstW = false
            sb.append('"').append(escapeJson(k)).append("\":").append(v)
        }
        sb.append("},\"hourlyCounts\":[")
        hourlyCounts.forEachIndexed { idx, c ->
            if (idx > 0) sb.append(',')
            sb.append(c)
        }
        sb.append("]}")
        sb.toString()
    }

    fun reset() = synchronized(lock) { resetUnlocked() }

    private fun resetUnlocked() {
        tokenWeights.clear()
        tokenWeights.putAll(seedWeights)
        hourlyCounts.clear()
        safeSamples = 0
        threatSamples = 0
        lastTrainedAtMs = 0L
    }

    private fun escapeJson(s: String): String =
        s.replace("\\", "\\\\").replace("\"", "\\\"")

    private fun loadFromJson(raw: String) {
        try {
            synchronized(lock) {
                tokenWeights.clear()
                tokenWeights.putAll(seedWeights)
                safeSamples = Regex("\"safeSamples\"\\s*:\\s*(\\d+)").find(raw)?.groupValues?.get(1)?.toIntOrNull() ?: 0
                threatSamples = Regex("\"threatSamples\"\\s*:\\s*(\\d+)").find(raw)?.groupValues?.get(1)?.toIntOrNull() ?: 0
                lastTrainedAtMs = Regex("\"lastTrainedAtMs\"\\s*:\\s*(\\d+)").find(raw)?.groupValues?.get(1)?.toLongOrNull() ?: 0L

                val weightsBlock = Regex("\"weights\"\\s*:\\s*\\{([^}]*)}").find(raw)?.groupValues?.get(1).orEmpty()
                if (weightsBlock.isNotBlank()) {
                    val entryRegex = Regex("\"((?:\\\\.|[^\"\\\\])*)\"\\s*:\\s*(-?\\d+(?:\\.\\d+)?(?:[eE][+-]?\\d+)?)")
                    entryRegex.findAll(weightsBlock).forEach { m ->
                        val key = m.groupValues[1].replace("\\\"", "\"").replace("\\\\", "\\")
                        val value = m.groupValues[2].toDoubleOrNull() ?: return@forEach
                        tokenWeights[key] = value.coerceIn(-2.5, 2.5)
                    }
                }

                hourlyCounts.clear()
                val hoursBlock = Regex("\"hourlyCounts\"\\s*:\\s*\\[([^]]*)]").find(raw)?.groupValues?.get(1).orEmpty()
                if (hoursBlock.isNotBlank()) {
                    hoursBlock.split(',').forEach { tok ->
                        tok.trim().toIntOrNull()?.let { hourlyCounts.add(it) }
                    }
                }
            }
        } catch (_: Throwable) {
            synchronized(lock) { resetUnlocked() }
        }
    }

    companion object {
        fun tokenizeDomain(domain: String): List<String> =
            domain.lowercase()
                .substringBeforeLast('.') // ignore bare TLD token for weight updates
                .split('.', '-', '_', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9')
                .map { it.trim() }
                .filter { it.length >= 3 }
                .distinct()

        fun shannonEntropy(input: String): Double {
            if (input.isEmpty()) return 0.0
            val counts = HashMap<Char, Int>()
            for (ch in input) counts[ch] = (counts[ch] ?: 0) + 1
            val len = input.length.toDouble()
            var h = 0.0
            for (c in counts.values) {
                val p = c / len
                h -= p * (ln(p) / ln(2.0))
            }
            return h
        }
    }
}
