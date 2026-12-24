package com.oneguard.netsec

import com.oneguard.netsec.util.NetUtils
import com.oneguard.netsec.vpn.PacketParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

class PacketParserTest {

    private fun buildDnsQueryBytes(domain: String, qType: Int, txId: Int = 0x1234): ByteArray {
        val out = ByteArrayOutputStream()
        out.write((txId ushr 8) and 0xFF)
        out.write(txId and 0xFF)
        out.write(0x01); out.write(0x00) // standard query, RD=1
        out.write(0x00); out.write(0x01) // QDCOUNT=1
        out.write(0x00); out.write(0x00) // ANCOUNT=0
        out.write(0x00); out.write(0x00) // NSCOUNT=0
        out.write(0x00); out.write(0x00) // ARCOUNT=0
        domain.split('.').forEach { label ->
            val bytes = label.toByteArray(Charsets.US_ASCII)
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0x00)
        out.write((qType ushr 8) and 0xFF); out.write(qType and 0xFF)
        out.write(0x00); out.write(0x01) // IN
        return out.toByteArray()
    }

    @Test
    fun parseDnsQueryAndBuildBlockedAResponse() {
        val dns = buildDnsQueryBytes("ads.doubleclick.net", PacketParser.DNS_TYPE_A, 0xABCD)
        val query = PacketParser.parseDnsQuery(dns, 0, dns.size)
        assertNotNull(query)
        assertEquals(0xABCD, query!!.txId)
        assertEquals("ads.doubleclick.net", query.domain)
        assertEquals("A", query.qTypeLabel())

        val resp = PacketParser.buildBlockedDnsPayload(dns, query)
        assertEquals(0xAB, resp[0].toInt() and 0xFF)
        assertEquals(0xCD, resp[1].toInt() and 0xFF)
        assertEquals(0x81, resp[2].toInt() and 0xFF) // QR=1, RD=1
        assertEquals(0x80, resp[3].toInt() and 0xFF) // RA=1, NOERROR
        assertEquals(1, ((resp[6].toInt() and 0xFF) shl 8) or (resp[7].toInt() and 0xFF)) // ANCOUNT=1
        // Last 4 bytes must be 0.0.0.0
        assertEquals(0, resp[resp.size - 4].toInt())
        assertEquals(0, resp[resp.size - 3].toInt())
        assertEquals(0, resp[resp.size - 2].toInt())
        assertEquals(0, resp[resp.size - 1].toInt())
    }

    @Test
    fun buildBlockedNxdomainForHttpsQuery() {
        val dns = buildDnsQueryBytes("tracker.example.com", 65, 0x2222)
        val query = PacketParser.parseDnsQuery(dns, 0, dns.size)!!
        val resp = PacketParser.buildBlockedDnsPayload(dns, query)
        assertEquals(0x83, resp[3].toInt() and 0xFF) // RCODE = 3 (NXDOMAIN)
        assertEquals(0, resp[7].toInt() and 0xFF) // ANCOUNT = 0
    }

    @Test
    fun ipv4UdpRoundTripHasValidChecksum() {
        val payload = buildDnsQueryBytes("example.com", 1)
        val srcIp = byteArrayOf(10, 111, 222.toByte(), 2)
        val dstIp = byteArrayOf(10, 111, 222.toByte(), 1)
        val pkt = PacketParser.buildIpv4UdpResponse(srcIp, dstIp, 53, 45678, payload)

        // Internet checksum over valid IPv4 header including checksum field must be 0
        assertEquals(0, NetUtils.internetChecksum(pkt, 0, 20))

        val parsed = PacketParser.parseIpv4(pkt, pkt.size)
        assertNotNull(parsed)
        assertEquals(PacketParser.PROTO_UDP, parsed!!.protocol)
        assertEquals("10.111.222.2", parsed.srcIpStr)
        assertEquals("10.111.222.1", parsed.dstIpStr)

        val udp = PacketParser.parseUdp(pkt, parsed.payloadOffset, parsed.payloadLength)
        assertNotNull(udp)
        assertEquals(53, udp!!.srcPort)
        assertEquals(45678, udp.dstPort)
    }

    @Test
    fun extractTlsSniFromClientHello() {
        val hostname = "tracking.secretapp.io".toByteArray(Charsets.US_ASCII)
        val sniEntry = ByteArrayOutputStream().apply {
            val listLen = 3 + hostname.size
            write((listLen ushr 8) and 0xFF); write(listLen and 0xFF)
            write(0x00) // host_name
            write((hostname.size ushr 8) and 0xFF); write(hostname.size and 0xFF)
            write(hostname)
        }.toByteArray()

        val extBlock = ByteArrayOutputStream().apply {
            write(0x00); write(0x00) // ext type server_name
            write((sniEntry.size ushr 8) and 0xFF); write(sniEntry.size and 0xFF)
            write(sniEntry)
        }.toByteArray()

        val body = ByteArrayOutputStream().apply {
            write(0x03); write(0x03) // TLS 1.2 client version
            write(ByteArray(32)) // random
            write(0x00) // session id len = 0
            write(0x00); write(0x02); write(0x13); write(0x01) // cipher suite
            write(0x01); write(0x00) // compression
            write((extBlock.size ushr 8) and 0xFF); write(extBlock.size and 0xFF)
            write(extBlock)
        }.toByteArray()

        val record = ByteArrayOutputStream().apply {
            write(0x16); write(0x03); write(0x01) // TLS Handshake record
            val hsLen = 4 + body.size
            write((hsLen ushr 8) and 0xFF); write(hsLen and 0xFF)
            write(0x01) // ClientHello
            write((body.size ushr 16) and 0xFF)
            write((body.size ushr 8) and 0xFF)
            write(body.size and 0xFF)
            write(body)
        }.toByteArray()

        assertEquals("tracking.secretapp.io", PacketParser.extractTlsSni(record, 0, record.size))
        assertNull(PacketParser.extractTlsSni(byteArrayOf(0x17, 0x03, 0x03, 0x00, 0x05), 0, 5))
    }

    @Test
    fun subnetHostGenerationCapsAtSlash24() {
        val hosts = NetUtils.subnetHostIps("192.168.1.42", 24)
        assertEquals(254, hosts.size)
        assertTrue(hosts.contains("192.168.1.1"))
        assertTrue(hosts.contains("192.168.1.254"))

        val capped = NetUtils.subnetHostIps("10.0.5.12", 16)
        assertEquals(254, capped.size)
    }

    @Test
    fun ipv6UdpResponseParsesAndSetsNonZeroChecksum() {
        val dns = buildDnsQueryBytes("example.com", PacketParser.DNS_TYPE_AAAA, 0x55AA)
        val src = ByteArray(16).apply { this[0] = 0xFD.toByte(); this[15] = 2 }
        val dst = ByteArray(16).apply { this[0] = 0xFD.toByte(); this[15] = 1 }
        val pkt = PacketParser.buildIpv6UdpResponse(src, dst, 53, 53000, dns)

        val parsed = PacketParser.parseIpv6(pkt, pkt.size)
        assertNotNull(parsed)
        assertEquals(PacketParser.PROTO_UDP, parsed!!.nextHeader)
        val udp = PacketParser.parseUdp(pkt, parsed.payloadOffset, parsed.payloadLength)
        assertNotNull(udp)
        assertEquals(53, udp!!.srcPort)
        assertEquals(53000, udp.dstPort)
        val csum = ((pkt[46].toInt() and 0xFF) shl 8) or (pkt[47].toInt() and 0xFF)
        assertTrue("IPv6 UDP checksum must be non-zero", csum != 0)
    }
}
