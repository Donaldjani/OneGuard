package com.oneguard.netsec.data

import com.oneguard.netsec.util.NetUtils
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.ArrayDeque
import java.util.concurrent.atomic.AtomicLong

class TrafficLogStore(
    private val maxEntries: Int = 500,
    private val onPersistTotals: ((Long, Long) -> Unit)? = null,
    initialCumulativeQueries: Long = 0L,
    initialCumulativeBlocked: Long = 0L
) {
    private val lock = Any()
    private val idGen = AtomicLong(1L)
    private val buffer = ArrayDeque<TrafficLogEntry>(maxEntries)
    private val blockedDomainCounts = HashMap<String, Long>()

    private val _entries = MutableStateFlow<List<TrafficLogEntry>>(emptyList())
    val entries: StateFlow<List<TrafficLogEntry>> = _entries.asStateFlow()

    private var totalQueries = 0L
    private var blockedCount = 0L
    private var firewallBlockedPackets = 0L
    private var allowedCount = 0L
    private var cumulativeQueries = initialCumulativeQueries
    private var cumulativeBlocked = initialCumulativeBlocked
    private var persistTick = 0

    private val _stats = MutableStateFlow(
        TrafficStats(
            cumulativeQueries = cumulativeQueries,
            cumulativeBlocked = cumulativeBlocked
        )
    )
    val stats: StateFlow<TrafficStats> = _stats.asStateFlow()

    fun record(
        type: TrafficType,
        target: String,
        queryTypeOrProto: String,
        blocked: Boolean,
        reason: String,
        source: RuleSource,
        latencyMs: Long = 0,
        detail: String = ""
    ) {
        val entry = TrafficLogEntry(
            id = idGen.getAndIncrement(),
            timestampMs = System.currentTimeMillis(),
            type = type,
            target = target,
            queryTypeOrProto = queryTypeOrProto,
            blocked = blocked,
            reason = reason,
            source = source,
            latencyMs = latencyMs,
            detail = detail
        )
        var snapshotQueries = 0L
        var snapshotBlocked = 0L
        var shouldPersist = false

        synchronized(lock) {
            buffer.addFirst(entry)
            while (buffer.size > maxEntries) {
                buffer.removeLast()
            }
            if (type == TrafficType.DNS) {
                totalQueries++
                cumulativeQueries++
                if (blocked) {
                    blockedCount++
                    cumulativeBlocked++
                    val norm = NetUtils.normalizeDomain(target)
                    if (norm.isNotEmpty()) {
                        blockedDomainCounts[norm] = (blockedDomainCounts[norm] ?: 0L) + 1L
                    }
                } else {
                    allowedCount++
                }
            } else {
                if (blocked) {
                    firewallBlockedPackets++
                    blockedCount++
                    cumulativeBlocked++
                    val key = target.ifBlank { "blocked-packet" }
                    blockedDomainCounts[key] = (blockedDomainCounts[key] ?: 0L) + 1L
                }
            }

            persistTick++
            if (persistTick >= 10) {
                persistTick = 0
                shouldPersist = true
                snapshotQueries = cumulativeQueries
                snapshotBlocked = cumulativeBlocked
            }

            val topBlocked = blockedDomainCounts.entries
                .sortedByDescending { it.value }
                .take(6)
                .map { it.key to it.value }

            _entries.value = buffer.toList()
            _stats.value = TrafficStats(
                totalQueries = totalQueries,
                blockedCount = blockedCount,
                firewallBlockedPackets = firewallBlockedPackets,
                allowedCount = allowedCount,
                cumulativeQueries = cumulativeQueries,
                cumulativeBlocked = cumulativeBlocked,
                topBlockedDomains = topBlocked
            )
        }
        if (shouldPersist) {
            onPersistTotals?.invoke(snapshotQueries, snapshotBlocked)
        }
    }

    fun clear() {
        synchronized(lock) {
            buffer.clear()
            blockedDomainCounts.clear()
            totalQueries = 0
            blockedCount = 0
            firewallBlockedPackets = 0
            allowedCount = 0
            _entries.value = emptyList()
            _stats.value = TrafficStats(
                cumulativeQueries = cumulativeQueries,
                cumulativeBlocked = cumulativeBlocked
            )
        }
    }

    fun exportCsv(): String {
        val snapshot = _entries.value
        val sb = StringBuilder()
        sb.appendLine("Time,Type,Target,QueryOrProto,Action,Reason,LatencyMs,Detail")
        snapshot.forEach { e ->
            val action = if (e.blocked) "BLOCKED" else "ALLOWED"
            val escTarget = e.target.replace("\"", "\"\"")
            val escReason = e.reason.replace("\"", "\"\"")
            val escDetail = e.detail.replace("\"", "\"\"")
            sb.appendLine(
                "${NetUtils.formatDateTime(e.timestampMs)},${e.type},\"$escTarget\",${e.queryTypeOrProto},$action,\"$escReason\",${e.latencyMs},\"$escDetail\""
            )
        }
        return sb.toString()
    }
}
