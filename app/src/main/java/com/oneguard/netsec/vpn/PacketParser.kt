package com.oneguard.netsec.vpn

import com.oneguard.netsec.util.NetUtils

object PacketParser {

    const val PROTO_ICMP = 1
    const val PROTO_TCP = 6
    const val PROTO_UDP = 17

    const val DNS_TYPE_A = 1
    const val DNS_TYPE_AAAA = 28

    data class Ipv4Packet(
        val headerLength: Int,
        val totalLength: Int,
        val protocol: Int,
        val srcIp: ByteArray,
        val dstIp: ByteArray,
        val srcIpStr: String,
        val dstIpStr: String,
        val payloadOffset: Int,
        val payloadLength: Int
    )

    data class TransportInfo(
        val srcPort: Int,
        val dstPort: Int,
        val payloadOffset: Int,
        val payloadLength: Int
    )

    data class DnsQuery(
        val txId: Int,
        val domain: String,
        val qType: Int,
        val qClass: Int,
        val questionEndOffset: Int // relative to start of DNS payload
    ) {
        fun qTypeLabel(): String = when (qType) {
            1 -> "A"
            2 -> "NS"
            5 -> "CNAME"
            6 -> "SOA"
            12 -> "PTR"
            15 -> "MX"
            16 -> "TXT"
            28 -> "AAAA"
            33 -> "SRV"
            64 -> "SVCB"
            65 -> "HTTPS"
            255 -> "ANY"
            else -> "TYPE$qType"
        }
    }

    fun parseIpv4(buffer: ByteArray, length: Int): Ipv4Packet? {
        if (length < 20) return null
        val version = (buffer[0].toInt() and 0xF0) ushr 4
        if (version != 4) return null
        val ihl = (buffer[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl) return null
        val totalLen = ((buffer[2].toInt() and 0xFF) shl 8) or (buffer[3].toInt() and 0xFF)
        val effectiveLen = if (totalLen in ihl..length) totalLen else length
        val proto = buffer[9].toInt() and 0xFF
        val srcIp = buffer.copyOfRange(12, 16)
        val dstIp = buffer.copyOfRange(16, 20)
        return Ipv4Packet(
            headerLength = ihl,
            totalLength = effectiveLen,
            protocol = proto,
            srcIp = srcIp,
            dstIp = dstIp,
            srcIpStr = NetUtils.ipv4BytesToString(srcIp),
            dstIpStr = NetUtils.ipv4BytesToString(dstIp),
            payloadOffset = ihl,
            payloadLength = effectiveLen - ihl
        )
    }

    data class Ipv6Packet(
        val nextHeader: Int,
        val payloadLength: Int,
        val srcIp: ByteArray,
        val dstIp: ByteArray,
        val dstIpStr: String,
        val payloadOffset: Int
    )

    fun parseIpv6(buffer: ByteArray, length: Int): Ipv6Packet? {
        if (length < 40) return null
        val version = (buffer[0].toInt() and 0xF0) ushr 4
        if (version != 6) return null
        val payloadLen = ((buffer[4].toInt() and 0xFF) shl 8) or (buffer[5].toInt() and 0xFF)
        val nextHeader = buffer[6].toInt() and 0xFF
        val srcIp = buffer.copyOfRange(8, 24)
        val dstIp = buffer.copyOfRange(24, 40)
        val dstIpStr = buildString {
            for (i in 0 until 8) {
                val word = ((dstIp[i * 2].toInt() and 0xFF) shl 8) or (dstIp[i * 2 + 1].toInt() and 0xFF)
                if (i > 0) append(':')
                append(word.toString(16))
            }
        }
        val effectivePayloadLen = payloadLen.coerceAtMost(length - 40)
        return Ipv6Packet(nextHeader, effectivePayloadLen, srcIp, dstIp, dstIpStr, 40)
    }

    /**
     * Wraps a DNS response payload in a valid IPv6 + UDP packet with pseudo-header checksum.
     */
    fun buildIpv6UdpResponse(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val udpLen = 8 + payload.size
        val pkt = ByteArray(40 + udpLen)

        // IPv6 header
        pkt[0] = 0x60.toByte() // version 6
        pkt[4] = ((udpLen ushr 8) and 0xFF).toByte()
        pkt[5] = (udpLen and 0xFF).toByte()
        pkt[6] = PROTO_UDP.toByte()
        pkt[7] = 64.toByte() // Hop Limit
        System.arraycopy(srcIp, 0, pkt, 8, 16)
        System.arraycopy(dstIp, 0, pkt, 24, 16)

        // UDP header
        pkt[40] = ((srcPort ushr 8) and 0xFF).toByte()
        pkt[41] = (srcPort and 0xFF).toByte()
        pkt[42] = ((dstPort ushr 8) and 0xFF).toByte()
        pkt[43] = (dstPort and 0xFF).toByte()
        pkt[44] = ((udpLen ushr 8) and 0xFF).toByte()
        pkt[45] = (udpLen and 0xFF).toByte()
        pkt[46] = 0x00; pkt[47] = 0x00
        System.arraycopy(payload, 0, pkt, 48, payload.size)

        // Compute mandatory IPv6 UDP checksum via pseudo-header
        val pseudo = ByteArray(40 + udpLen)
        System.arraycopy(srcIp, 0, pseudo, 0, 16)
        System.arraycopy(dstIp, 0, pseudo, 16, 16)
        pseudo[32] = ((udpLen ushr 24) and 0xFF).toByte()
        pseudo[33] = ((udpLen ushr 16) and 0xFF).toByte()
        pseudo[34] = ((udpLen ushr 8) and 0xFF).toByte()
        pseudo[35] = (udpLen and 0xFF).toByte()
        pseudo[39] = PROTO_UDP.toByte()
        System.arraycopy(pkt, 40, pseudo, 40, udpLen)

        var csum = NetUtils.internetChecksum(pseudo, 0, pseudo.size)
        if (csum == 0) csum = 0xFFFF
        pkt[46] = ((csum ushr 8) and 0xFF).toByte()
        pkt[47] = (csum and 0xFF).toByte()
        return pkt
    }

    fun parseIpv6DestinationInfo(buffer: ByteArray, length: Int): Triple<Int, String, TransportInfo?>? {
        val v6 = parseIpv6(buffer, length) ?: return null
        val transport = when (v6.nextHeader) {
            PROTO_TCP -> parseTcp(buffer, 40, v6.payloadLength)
            PROTO_UDP -> parseUdp(buffer, 40, v6.payloadLength)
            else -> null
        }
        return Triple(v6.nextHeader, v6.dstIpStr, transport)
    }

    fun parseUdp(buffer: ByteArray, offset: Int, length: Int): TransportInfo? {
        if (length < 8) return null
        val srcPort = ((buffer[offset].toInt() and 0xFF) shl 8) or (buffer[offset + 1].toInt() and 0xFF)
        val dstPort = ((buffer[offset + 2].toInt() and 0xFF) shl 8) or (buffer[offset + 3].toInt() and 0xFF)
        return TransportInfo(
            srcPort = srcPort,
            dstPort = dstPort,
            payloadOffset = offset + 8,
            payloadLength = length - 8
        )
    }

    fun parseTcp(buffer: ByteArray, offset: Int, length: Int): TransportInfo? {
        if (length < 20) return null
        val srcPort = ((buffer[offset].toInt() and 0xFF) shl 8) or (buffer[offset + 1].toInt() and 0xFF)
        val dstPort = ((buffer[offset + 2].toInt() and 0xFF) shl 8) or (buffer[offset + 3].toInt() and 0xFF)
        val dataOffset = ((buffer[offset + 12].toInt() and 0xF0) ushr 4) * 4
        if (dataOffset < 20 || dataOffset > length) return null
        return TransportInfo(
            srcPort = srcPort,
            dstPort = dstPort,
            payloadOffset = offset + dataOffset,
            payloadLength = length - dataOffset
        )
    }

    fun parseDnsQuery(buffer: ByteArray, offset: Int, length: Int): DnsQuery? {
        if (length < 12) return null
        val txId = ((buffer[offset].toInt() and 0xFF) shl 8) or (buffer[offset + 1].toInt() and 0xFF)
        val flags = ((buffer[offset + 2].toInt() and 0xFF) shl 8) or (buffer[offset + 3].toInt() and 0xFF)
        val isResponse = (flags and 0x8000) != 0
        if (isResponse) return null
        val qdCount = ((buffer[offset + 4].toInt() and 0xFF) shl 8) or (buffer[offset + 5].toInt() and 0xFF)
        if (qdCount < 1) return null

        val sb = StringBuilder()
        var pos = offset + 12
        val end = offset + length
        var labels = 0
        while (pos < end && labels < 128) {
            val len = buffer[pos].toInt() and 0xFF
            pos++
            if (len == 0) break
            if ((len and 0xC0) == 0xC0) return null // unexpected pointer in query QNAME
            if (pos + len > end) return null
            if (sb.isNotEmpty()) sb.append('.')
            for (i in 0 until len) {
                sb.append((buffer[pos + i].toInt() and 0xFF).toChar())
            }
            pos += len
            labels++
        }
        if (pos + 4 > end) return null
        val qType = ((buffer[pos].toInt() and 0xFF) shl 8) or (buffer[pos + 1].toInt() and 0xFF)
        val qClass = ((buffer[pos + 2].toInt() and 0xFF) shl 8) or (buffer[pos + 3].toInt() and 0xFF)
        pos += 4

        val domain = sb.toString().lowercase()
        if (domain.isBlank()) return null

        return DnsQuery(
            txId = txId,
            domain = domain,
            qType = qType,
            qClass = qClass,
            questionEndOffset = pos - offset
        )
    }

    /**
     * Synthesizes a valid RFC 1035 blocked DNS response:
     * - A query -> 0.0.0.0 (TTL 60)
     * - AAAA query -> :: (TTL 60)
     * - Others (HTTPS/SVCB/etc.) -> NXDOMAIN
     */
    fun buildBlockedDnsPayload(requestDns: ByteArray, query: DnsQuery): ByteArray {
        val questionLen = (query.questionEndOffset - 12).coerceAtLeast(0)
        val safeQuestionEnd = (12 + questionLen).coerceAtMost(requestDns.size)
        return when (query.qType) {
            DNS_TYPE_A -> {
                val out = ByteArray(12 + questionLen + 16)
                writeDnsHeader(out, query.txId, flags = 0x8180, anCount = 1)
                System.arraycopy(requestDns, 12, out, 12, safeQuestionEnd - 12)
                val a = 12 + questionLen
                out[a] = 0xC0.toByte(); out[a + 1] = 0x0C.toByte() // pointer to QNAME
                out[a + 2] = 0x00; out[a + 3] = 0x01 // TYPE A
                out[a + 4] = 0x00; out[a + 5] = 0x01 // CLASS IN
                out[a + 6] = 0x00; out[a + 7] = 0x00; out[a + 8] = 0x00; out[a + 9] = 60 // TTL 60s
                out[a + 10] = 0x00; out[a + 11] = 0x04 // RDLENGTH 4
                // 0.0.0.0
                out
            }

            DNS_TYPE_AAAA -> {
                val out = ByteArray(12 + questionLen + 28)
                writeDnsHeader(out, query.txId, flags = 0x8180, anCount = 1)
                System.arraycopy(requestDns, 12, out, 12, safeQuestionEnd - 12)
                val a = 12 + questionLen
                out[a] = 0xC0.toByte(); out[a + 1] = 0x0C.toByte()
                out[a + 2] = 0x00; out[a + 3] = 28 // TYPE AAAA
                out[a + 4] = 0x00; out[a + 5] = 0x01 // CLASS IN
                out[a + 6] = 0x00; out[a + 7] = 0x00; out[a + 8] = 0x00; out[a + 9] = 60
                out[a + 10] = 0x00; out[a + 11] = 16 // RDLENGTH 16 (::)
                out
            }

            else -> {
                // NXDOMAIN
                val out = ByteArray(12 + questionLen)
                writeDnsHeader(out, query.txId, flags = 0x8183, anCount = 0)
                System.arraycopy(requestDns, 12, out, 12, safeQuestionEnd - 12)
                out
            }
        }
    }

    private fun writeDnsHeader(out: ByteArray, txId: Int, flags: Int, anCount: Int) {
        out[0] = ((txId ushr 8) and 0xFF).toByte()
        out[1] = (txId and 0xFF).toByte()
        out[2] = ((flags ushr 8) and 0xFF).toByte()
        out[3] = (flags and 0xFF).toByte()
        out[4] = 0x00; out[5] = 0x01 // QDCOUNT = 1
        out[6] = ((anCount ushr 8) and 0xFF).toByte()
        out[7] = (anCount and 0xFF).toByte()
        out[8] = 0x00; out[9] = 0x00 // NSCOUNT = 0
        out[10] = 0x00; out[11] = 0x00 // ARCOUNT = 0
    }

    /**
     * Wraps a DNS response payload in a valid IPv4 + UDP packet targeting the original sender.
     */
    fun buildIpv4UdpResponse(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val ipHeaderLen = 20
        val udpHeaderLen = 8
        val totalLen = ipHeaderLen + udpHeaderLen + payload.size
        val pkt = ByteArray(totalLen)

        // IPv4 header
        pkt[0] = 0x45.toByte() // version 4, IHL 5 (20 bytes)
        pkt[1] = 0x00
        pkt[2] = ((totalLen ushr 8) and 0xFF).toByte()
        pkt[3] = (totalLen and 0xFF).toByte()
        pkt[4] = 0x00; pkt[5] = 0x01 // identification
        pkt[6] = 0x40.toByte(); pkt[7] = 0x00 // DF flag
        pkt[8] = 64.toByte() // TTL
        pkt[9] = PROTO_UDP.toByte()
        // checksum at [10..11] filled below
        System.arraycopy(srcIp, 0, pkt, 12, 4)
        System.arraycopy(dstIp, 0, pkt, 16, 4)

        val ipChecksum = NetUtils.internetChecksum(pkt, 0, ipHeaderLen)
        pkt[10] = ((ipChecksum ushr 8) and 0xFF).toByte()
        pkt[11] = (ipChecksum and 0xFF).toByte()

        // UDP header
        val udpLen = udpHeaderLen + payload.size
        pkt[20] = ((srcPort ushr 8) and 0xFF).toByte()
        pkt[21] = (srcPort and 0xFF).toByte()
        pkt[22] = ((dstPort ushr 8) and 0xFF).toByte()
        pkt[23] = (dstPort and 0xFF).toByte()
        pkt[24] = ((udpLen ushr 8) and 0xFF).toByte()
        pkt[25] = (udpLen and 0xFF).toByte()
        pkt[26] = 0x00; pkt[27] = 0x00 // UDP checksum optional for IPv4

        System.arraycopy(payload, 0, pkt, 28, payload.size)
        return pkt
    }

    /**
     * Extracts the SNI (Server Name Indication) hostname from a raw TLS ClientHello payload.
     * Used by the App Firewall to show which domain a blocked app attempted to contact.
     */
    fun extractTlsSni(buffer: ByteArray, offset: Int, length: Int): String? {
        if (length < 43) return null
        val end = offset + length
        // TLS Handshake record (0x16), SSL/TLS version 0x03xx
        if ((buffer[offset].toInt() and 0xFF) != 0x16) return null
        if ((buffer[offset + 1].toInt() and 0xFF) != 0x03) return null
        // Handshake type ClientHello (0x01)
        if ((buffer[offset + 5].toInt() and 0xFF) != 0x01) return null

        var pos = offset + 5 + 4 + 2 + 32 // handshake hdr + client version + random
        if (pos >= end) return null

        // Session ID
        val sessionIdLen = buffer[pos].toInt() and 0xFF
        pos += 1 + sessionIdLen
        if (pos + 2 > end) return null

        // Cipher suites
        val cipherLen = ((buffer[pos].toInt() and 0xFF) shl 8) or (buffer[pos + 1].toInt() and 0xFF)
        pos += 2 + cipherLen
        if (pos + 1 > end) return null

        // Compression methods
        val compLen = buffer[pos].toInt() and 0xFF
        pos += 1 + compLen
        if (pos + 2 > end) return null

        // Extensions
        val extTotalLen = ((buffer[pos].toInt() and 0xFF) shl 8) or (buffer[pos + 1].toInt() and 0xFF)
        pos += 2
        val extEnd = (pos + extTotalLen).coerceAtMost(end)

        while (pos + 4 <= extEnd) {
            val extType = ((buffer[pos].toInt() and 0xFF) shl 8) or (buffer[pos + 1].toInt() and 0xFF)
            val extLen = ((buffer[pos + 2].toInt() and 0xFF) shl 8) or (buffer[pos + 3].toInt() and 0xFF)
            pos += 4
            if (pos + extLen > extEnd) break
            if (extType == 0x0000 && extLen >= 5) { // server_name
                val listLen = ((buffer[pos].toInt() and 0xFF) shl 8) or (buffer[pos + 1].toInt() and 0xFF)
                var sPos = pos + 2
                val sEnd = (sPos + listLen).coerceAtMost(pos + extLen)
                while (sPos + 3 <= sEnd) {
                    val nameType = buffer[sPos].toInt() and 0xFF
                    val nameLen = ((buffer[sPos + 1].toInt() and 0xFF) shl 8) or (buffer[sPos + 2].toInt() and 0xFF)
                    sPos += 3
                    if (sPos + nameLen > sEnd) break
                    if (nameType == 0 && nameLen > 0) {
                        val name = String(buffer, sPos, nameLen, Charsets.US_ASCII)
                        if (name.contains('.')) return name.lowercase()
                    }
                    sPos += nameLen
                }
            }
            pos += extLen
        }
        return null
    }
}
