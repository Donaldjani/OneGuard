package com.oneguard.netsec.security

import com.oneguard.netsec.data.IdsAnomaly
import com.oneguard.netsec.data.RiskLevel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.ArrayDeque
import java.util.concurrent.atomic.AtomicLong
import kotlin.math.log2

/**
 * Real-time on-device Intrusion & Anomaly Detection (IDS) engine:
 * - High-entropy DGA (Domain Generation Algorithm) domain detection
 * - Domain burst spike detection (possible adware / spyware / beacon loop)
 * - Raw-IP unusual port attempt detection from blocked firewall apps
 */
class IdsEngine(private val maxAlerts: Int = 60) {

    private val lock = Any()
    private val idGen = AtomicLong(1L)
    private val alerts = ArrayDeque<IdsAnomaly>(maxAlerts)
    private val recentDomainHits = HashMap<String, ArrayDeque<Long>>()
    private val lastAlertTime = HashMap<String, Long>()

    private val _anomalies = MutableStateFlow<List<IdsAnomaly>>(emptyList())
    val anomalies: StateFlow<List<IdsAnomaly>> = _anomalies.asStateFlow()

    fun inspectDns(domain: String, blocked: Boolean, screenInteractive: Boolean): IdsAnomaly? {
        val norm = domain.lowercase().trimEnd('.')
        val now = System.currentTimeMillis()
        var triggered: IdsAnomaly? = null

        // 1. Burst spike check (>25 identical requests within 5 seconds)
        val hitBurst = synchronized(lock) {
            if (recentDomainHits.size > 400) {
                recentDomainHits.entries.removeAll {
                    val last = it.value.peekLast()
                    last == null || now - last > 15_000L
                }
            }
            val q = recentDomainHits.getOrPut(norm) { ArrayDeque() }
            q.addLast(now)
            while (true) {
                val first = q.peekFirst() ?: break
                if (now - first > 5000L) q.removeFirst() else break
            }
            q.size >= 25
        }

        if (hitBurst) {
            triggered = emitIfNotCooling(
                key = "burst:$norm",
                cooldownMs = 60_000L,
                title = "Traffic Burst Detected",
                target = norm,
                detail = "25+ queries in 5 seconds" + (if (!screenInteractive) " while screen is off!" else "") +
                    (if (blocked) " (blocked loop)" else ""),
                level = if (!screenInteractive) RiskLevel.CRITICAL else RiskLevel.WARNING
            )
        }

        // 2. DGA / high-entropy domain heuristic (long random leftmost label)
        val leftLabel = norm.substringBefore('.')
        if (triggered == null && looksLikeDgaLabel(leftLabel) && !norm.endsWith(".arpa")) {
            triggered = emitIfNotCooling(
                key = "dga:$norm",
                cooldownMs = 120_000L,
                title = "High-Entropy / Possible DGA Domain",
                target = norm,
                detail = "Random-looking subdomain (${"%.2f".format(shannonEntropy(leftLabel))} bits/char entropy) — possible malware beacon or tracking ID.",
                level = RiskLevel.WARNING
            )
        }

        return triggered
    }

    fun inspectFirewallDrop(target: String, proto: String): IdsAnomaly? {
        val isRawIp = Regex("^\\d+\\.\\d+\\.\\d+\\.\\d+:\\d+$").matches(target)
        if (!isRawIp) return null
        val port = target.substringAfterLast(':').toIntOrNull() ?: return null
        if (port in setOf(80, 443, 53)) return null
        return emitIfNotCooling(
            key = "rawip:$target",
            cooldownMs = 90_000L,
            title = "Blocked Raw-IP Non-Standard Port",
            target = target,
            detail = "Blocked app tried direct $proto connection bypassing DNS on port $port.",
            level = RiskLevel.WARNING
        )
    }

    fun clear() {
        synchronized(lock) {
            alerts.clear()
            recentDomainHits.clear()
            _anomalies.value = emptyList()
        }
    }

    private fun emitIfNotCooling(
        key: String,
        cooldownMs: Long,
        title: String,
        target: String,
        detail: String,
        level: RiskLevel
    ): IdsAnomaly? {
        val now = System.currentTimeMillis()
        synchronized(lock) {
            val prev = lastAlertTime[key] ?: 0L
            if (now - prev < cooldownMs) return null
            lastAlertTime[key] = now
            val anomaly = IdsAnomaly(
                id = idGen.getAndIncrement(),
                timestampMs = now,
                title = title,
                target = target,
                detail = detail,
                level = level
            )
            alerts.addFirst(anomaly)
            while (alerts.size > maxAlerts) alerts.removeLast()
            _anomalies.value = alerts.toList()
            return anomaly
        }
    }

    companion object {
        fun shannonEntropy(input: String): Double {
            if (input.isEmpty()) return 0.0
            val counts = HashMap<Char, Int>()
            input.forEach { ch -> counts[ch] = (counts[ch] ?: 0) + 1 }
            val len = input.length.toDouble()
            return counts.values.sumOf { c ->
                val p = c / len
                -p * log2(p)
            }
        }

        fun looksLikeDgaLabel(label: String): Boolean {
            if (label.length < 18) return false
            if (label.contains("cdn") || label.contains("static") || label.contains("edge")) return false
            val digitCount = label.count { it.isDigit() }
            val entropy = shannonEntropy(label)
            return entropy >= 3.85 && digitCount >= 4
        }
    }
}
