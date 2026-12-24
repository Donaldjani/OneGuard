package com.oneguard.netsec.vpn

/**
 * Thread-safe LRU DNS wire-response cache with TTL + stale-while-revalidate.
 * Rewrites the 2-byte DNS transaction ID on hit so every query gets its matching response instantly.
 */
class DnsCache(private val maxEntries: Int = 256) {

    data class CacheEntry(
        val responseBytes: ByteArray,
        val expiresAtMs: Long,
        val staleUntilMs: Long
    )

    data class LookupResult(
        val responseBytes: ByteArray,
        val isStale: Boolean
    )

    private val lock = Any()
    private val map = object : LinkedHashMap<String, CacheEntry>(maxEntries, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, CacheEntry>?): Boolean {
            return size > maxEntries
        }
    }

    fun get(domain: String, qType: Int, txId: Int, nowMs: Long = System.currentTimeMillis()): LookupResult? {
        val key = "${domain.lowercase()}|$qType"
        val entry = synchronized(lock) {
            val e = map[key] ?: return null
            if (nowMs > e.staleUntilMs) {
                map.remove(key)
                return null
            }
            e
        }
        val copy = entry.responseBytes.clone()
        if (copy.size >= 2) {
            copy[0] = ((txId ushr 8) and 0xFF).toByte()
            copy[1] = (txId and 0xFF).toByte()
        }
        return LookupResult(copy, isStale = nowMs > entry.expiresAtMs)
    }

    fun put(
        domain: String,
        qType: Int,
        responseBytes: ByteArray,
        ttlSeconds: Long = 120L,
        nowMs: Long = System.currentTimeMillis()
    ) {
        if (responseBytes.size < 12) return
        val clampedTtlMs = ttlSeconds.coerceIn(20L, 1800L) * 1000L
        val key = "${domain.lowercase()}|$qType"
        val entry = CacheEntry(
            responseBytes = responseBytes.clone(),
            expiresAtMs = nowMs + clampedTtlMs,
            staleUntilMs = nowMs + clampedTtlMs + 5 * 60_000L
        )
        synchronized(lock) {
            map[key] = entry
        }
    }

    fun size(): Int = synchronized(lock) { map.size }

    fun clear() = synchronized(lock) { map.clear() }
}
