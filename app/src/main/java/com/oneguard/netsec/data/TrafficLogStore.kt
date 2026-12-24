package com.oneguard.netsec.data

import com.oneguard.netsec.util.NetUtils
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.ArrayDeque
import java.util.concurrent.atomic.AtomicLong

data class TrafficStats(
    val totalQueries: Long = 0,
    val blockedCount: Long = 0,
    val firewallBlockedPackets: Long = 0,
    val allowedCount: Long = 0
)

class TrafficLogStore(private val maxEntries: Int = 500) {
    private val lock = Any()
    private val idGen = AtomicLong(1L)
    private val buffer = ArrayDeque<TrafficLogEntry>(maxEntries)

    private val _entries = MutableStateFlow<List<TrafficLogEntry>>(emptyList())
    val entries: StateFlow<List<TrafficLogEntry>> = _entries.asStateFlow()

    private val _stats = MutableStateFlow(TrafficStats())
    val stats: StateFlow<TrafficStats> = _stats.asStateFlow()

    private var totalQueries = 0L
    private var blockedCount = 0L
    private var firewallBlockedPackets = 0L
    private var allowedCount = 0L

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
        synchronized(lock) {
            buffer.addFirst(entry)
            while (buffer.size > maxEntries) {
                buffer.removeLast()
            }
            if (type == TrafficType.DNS) {
                totalQueries++
                if (blocked) blockedCount++ else allowedCount++
            } else {
                if (blocked) {
                    firewallBlockedPackets++
                    blockedCount++
                }
            }
            _entries.value = buffer.toList()
            _stats.value = TrafficStats(
                totalQueries = totalQueries,
                blockedCount = blockedCount,
                firewallBlockedPackets = firewallBlockedPackets,
                allowedCount = allowedCount
            )
        }
    }

    fun clear() {
        synchronized(lock) {
            buffer.clear()
            totalQueries = 0
            blockedCount = 0
            firewallBlockedPackets = 0
            allowedCount = 0
            _entries.value = emptyList()
            _stats.value = TrafficStats()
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
