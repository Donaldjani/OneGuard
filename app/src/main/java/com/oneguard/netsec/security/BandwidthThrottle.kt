package com.oneguard.netsec.security

import kotlinx.coroutines.delay

/**
 * Simple thread-safe token-bucket rate limiter shared across parallel download streams.
 * A limit of `maxMbps <= 0` disables throttling (full available link speed).
 */
class BandwidthThrottle(maxMbps: Int) {
    private val bytesPerSec: Double = if (maxMbps > 0) (maxMbps * 1_000_000.0) / 8.0 else 0.0
    private val lock = Any()
    private var nextAllowedNs: Long = System.nanoTime()

    val enabled: Boolean get() = bytesPerSec > 0.0

    suspend fun acquire(bytes: Int) {
        if (!enabled || bytes <= 0) return
        val waitMs = synchronized(lock) {
            val now = System.nanoTime()
            if (nextAllowedNs < now) {
                nextAllowedNs = now
            }
            val durationNs = ((bytes / bytesPerSec) * 1_000_000_000.0).toLong()
            val targetNs = nextAllowedNs
            nextAllowedNs += durationNs
            ((targetNs - now) / 1_000_000L).coerceAtLeast(0L)
        }
        if (waitMs > 0L) {
            delay(waitMs)
        }
    }
}
