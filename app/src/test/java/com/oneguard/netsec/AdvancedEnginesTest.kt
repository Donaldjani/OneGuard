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

    @Test
    fun dohReaderParsesContentLengthImmediatelyWithoutEof() {
        val dnsPayload = byteArrayOf(0x12, 0x34, 0x81.toByte(), 0x80.toByte(), 0, 1, 0, 1, 0, 0, 0, 0, 1, 2, 3, 4)
        val raw = ("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: ${dnsPayload.size}\r\n\r\n")
            .toByteArray(Charsets.US_ASCII) + dnsPayload
        val parsed = com.oneguard.netsec.vpn.DoHClient.readHttpDnsBody(java.io.ByteArrayInputStream(raw))
        assertNotNull(parsed)
        assertEquals(dnsPayload.size, parsed!!.size)
        assertEquals(0x12, parsed[0].toInt() and 0xFF)
    }

    @Test
    fun dohReaderParsesChunkedAndRejectsHttpError() {
        val dnsPayload = byteArrayOf(0xAB.toByte(), 0xCD.toByte(), 0x81.toByte(), 0x80.toByte(), 0, 1, 0, 0, 0, 0, 0, 0)
        val hexLen = dnsPayload.size.toString(16)
        val chunked = ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n$hexLen\r\n")
            .toByteArray(Charsets.US_ASCII) + dnsPayload + "\r\n0\r\n\r\n".toByteArray(Charsets.US_ASCII)
        val parsed = com.oneguard.netsec.vpn.DoHClient.readHttpDnsBody(java.io.ByteArrayInputStream(chunked))
        assertNotNull(parsed)
        assertEquals(dnsPayload.size, parsed!!.size)

        val errResp = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n".toByteArray(Charsets.US_ASCII)
        assertNull(com.oneguard.netsec.vpn.DoHClient.readHttpDnsBody(java.io.ByteArrayInputStream(errResp)))
    }

    @Test
    fun packetParserSafelyRejectsTruncatedAndCorruptPackets() {
        assertNull(com.oneguard.netsec.vpn.PacketParser.parseIpv4(byteArrayOf(0x45, 0x00), 2))
        assertNull(com.oneguard.netsec.vpn.PacketParser.parseIpv6(byteArrayOf(0x60, 0x00, 0x00), 3))
        assertNull(com.oneguard.netsec.vpn.PacketParser.parseUdp(ByteArray(4), 0, 4))
        assertNull(com.oneguard.netsec.vpn.PacketParser.parseTcp(ByteArray(10), 0, 10))
        assertNull(com.oneguard.netsec.vpn.PacketParser.parseDnsQuery(ByteArray(8), 0, 8))
    }

    @Test
    fun selectRaceCandidatesRespectsSingleAndMultiSelection() {
        val singleCf = com.oneguard.netsec.vpn.DoHClient.selectRaceCandidates(
            listOf(com.oneguard.netsec.data.DnsResolver.CLOUDFLARE_SEC)
        )
        assertEquals(
            listOf(
                com.oneguard.netsec.data.DnsResolver.CLOUDFLARE_SEC,
                com.oneguard.netsec.data.DnsResolver.QUAD9
            ),
            singleCf
        )

        val singleAdGuard = com.oneguard.netsec.vpn.DoHClient.selectRaceCandidates(
            listOf(com.oneguard.netsec.data.DnsResolver.ADGUARD)
        )
        assertEquals(
            listOf(
                com.oneguard.netsec.data.DnsResolver.ADGUARD,
                com.oneguard.netsec.data.DnsResolver.CLOUDFLARE_SEC
            ),
            singleAdGuard
        )

        val multi = com.oneguard.netsec.vpn.DoHClient.selectRaceCandidates(
            listOf(
                com.oneguard.netsec.data.DnsResolver.ADGUARD,
                com.oneguard.netsec.data.DnsResolver.QUAD9,
                com.oneguard.netsec.data.DnsResolver.ADGUARD,
                com.oneguard.netsec.data.DnsResolver.MULLVAD
            )
        )
        assertEquals(
            listOf(
                com.oneguard.netsec.data.DnsResolver.ADGUARD,
                com.oneguard.netsec.data.DnsResolver.QUAD9,
                com.oneguard.netsec.data.DnsResolver.MULLVAD
            ),
            multi
        )

        val emptyFallback = com.oneguard.netsec.vpn.DoHClient.selectRaceCandidates(emptyList())
        assertEquals(
            listOf(
                com.oneguard.netsec.data.DnsResolver.CLOUDFLARE_SEC,
                com.oneguard.netsec.data.DnsResolver.QUAD9
            ),
            emptyFallback
        )
    }
}
