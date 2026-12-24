package com.oneguard.netsec

import com.oneguard.netsec.security.IdsEngine
import com.oneguard.netsec.vpn.DnsCache
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AdvancedEnginesTest {

    @Test
    fun dnsCacheRewritesTxIdAndSupportsStaleWhileRevalidate() {
        val cache = DnsCache(maxEntries = 4)
        val resp = byteArrayOf(0x11, 0x22, 0x81.toByte(), 0x80.toByte(), 0, 1, 0, 1, 0, 0, 0, 0)
        cache.put("example.com", 1, resp, ttlSeconds = 30, nowMs = 1_000L)

        val fresh = cache.get("example.com", 1, txId = 0xBEEF, nowMs = 5_000L)
        assertNotNull(fresh)
        assertFalse(fresh!!.isStale)
        assertEquals(0xBE, fresh.responseBytes[0].toInt() and 0xFF)
        assertEquals(0xEF, fresh.responseBytes[1].toInt() and 0xFF)

        val stale = cache.get("example.com", 1, txId = 0xCAFE, nowMs = 40_000L)
        assertNotNull(stale)
        assertTrue(stale!!.isStale)

        val expired = cache.get("example.com", 1, txId = 0xCAFE, nowMs = 400_000L)
        assertNull(expired)
    }

    @Test
    fun idsEngineDetectsBurstAndHighEntropyDga() {
        assertTrue(IdsEngine.looksLikeDgaLabel("x9k2m7q4p8z1r5t3v6w0b"))
        assertFalse(IdsEngine.looksLikeDgaLabel("accounts"))
        assertFalse(IdsEngine.looksLikeDgaLabel("static-edge-assets-1234"))

        val ids = IdsEngine()
        var burstAlert: com.oneguard.netsec.data.IdsAnomaly? = null
        repeat(26) {
            val a = ids.inspectDns("noisy.tracker.example", blocked = true, screenInteractive = false)
            if (a != null) burstAlert = a
        }
        assertNotNull(burstAlert)
        assertEquals("Traffic Burst Detected", burstAlert!!.title)
    }
}
