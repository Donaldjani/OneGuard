package com.oneguard.netsec.util

import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object NetUtils {

    fun ipv4BytesToString(bytes: ByteArray, offset: Int = 0): String {
        return "${bytes[offset].toInt() and 0xFF}." +
            "${bytes[offset + 1].toInt() and 0xFF}." +
            "${bytes[offset + 2].toInt() and 0xFF}." +
            "${bytes[offset + 3].toInt() and 0xFF}"
    }

    fun ipv4IntToString(ip: Int): String {
        return "${(ip ushr 24) and 0xFF}." +
            "${(ip ushr 16) and 0xFF}." +
            "${(ip ushr 8) and 0xFF}." +
            "${ip and 0xFF}"
    }

    fun ipv4StringToInt(ip: String): Int? {
        val parts = ip.trim().split('.')
        if (parts.size != 4) return null
        var result = 0
        for (part in parts) {
            val octet = part.toIntOrNull() ?: return null
            if (octet !in 0..255) return null
            result = (result shl 8) or octet
        }
        return result
    }

    /**
     * Returns host IPv4 addresses to scan within a subnet, capped at a /24 window
     * centered on the device IP so large corporate/campus prefixes scan quickly.
     */
    fun subnetHostIps(deviceIp: String, prefixLength: Int): List<String> {
        val ipInt = ipv4StringToInt(deviceIp) ?: return emptyList()
        val effectivePrefix = prefixLength.coerceIn(24, 30)
        val mask = (-1 shl (32 - effectivePrefix))
        val network = ipInt and mask
        val broadcast = network or mask.inv()
        val hosts = ArrayList<String>()
        var current = network + 1
        while (current < broadcast) {
            hosts.add(ipv4IntToString(current))
            current++
        }
        return hosts
    }

    fun isPrivateIpv4(ip: String): Boolean {
        val ipInt = ipv4StringToInt(ip) ?: return false
        val first = (ipInt ushr 24) and 0xFF
        val second = (ipInt ushr 16) and 0xFF
        return first == 10 ||
            (first == 172 && second in 16..31) ||
            (first == 192 && second == 168) ||
            (first == 127) ||
            (first == 169 && second == 254)
    }

    fun isBogonOrNonRoutable(ip: String): Boolean {
        val ipInt = ipv4StringToInt(ip) ?: return false
        val first = (ipInt ushr 24) and 0xFF
        val second = (ipInt ushr 16) and 0xFF
        return first == 0 ||
            first == 10 ||
            first == 127 ||
            (first == 100 && second in 64..127) ||
            (first == 169 && second == 254) ||
            (first == 172 && second in 16..31) ||
            (first == 192 && second == 168)
    }

    fun internetChecksum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = 0
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            val word = ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
            sum += word
            if ((sum and 0xFFFF0000.toInt()) != 0) {
                sum = (sum and 0xFFFF) + (sum ushr 16)
            }
            i += 2
        }
        if (i < end) {
            val word = (data[i].toInt() and 0xFF) shl 8
            sum += word
            if ((sum and 0xFFFF0000.toInt()) != 0) {
                sum = (sum and 0xFFFF) + (sum ushr 16)
            }
        }
        while ((sum ushr 16) != 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return sum.inv() and 0xFFFF
    }

    fun normalizeDomain(raw: String): String {
        return raw.trim()
            .lowercase(Locale.ROOT)
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore('/')
            .substringBefore('?')
            .substringBefore('#')
            .substringBefore(':')
            .trimEnd('.')
    }

    fun formatTime(timestampMs: Long): String {
        val sdf = SimpleDateFormat("HH:mm:ss", Locale.US)
        return sdf.format(Date(timestampMs))
    }

    fun formatDateTime(timestampMs: Long): String {
        val sdf = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US)
        return sdf.format(Date(timestampMs))
    }

    fun formatBytesHex(bytes: ByteArray): String {
        return bytes.joinToString(":") { "%02X".format(it.toInt() and 0xFF) }
    }
}
