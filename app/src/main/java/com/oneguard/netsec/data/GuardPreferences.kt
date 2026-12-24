package com.oneguard.netsec.data

import android.content.Context
import android.content.SharedPreferences
import com.oneguard.netsec.util.NetUtils
import org.json.JSONArray
import org.json.JSONObject

class GuardPreferences(context: Context) {

    private val prefs: SharedPreferences =
        context.getSharedPreferences("oneguard_prefs", Context.MODE_PRIVATE)

    var vpnMode: VpnMode
        get() = try {
            VpnMode.valueOf(prefs.getString(KEY_VPN_MODE, VpnMode.DNS_SHIELD.name)!!)
        } catch (_: Exception) {
            VpnMode.DNS_SHIELD
        }
        set(value) = prefs.edit().putString(KEY_VPN_MODE, value.name).apply()

    var dnsResolver: DnsResolver
        get() = DnsResolver.fromId(prefs.getString(KEY_DNS_RESOLVER, DnsResolver.CLOUDFLARE_SEC.id))
        set(value) = prefs.edit().putString(KEY_DNS_RESOLVER, value.id).apply()

    var dohEnabled: Boolean
        get() = prefs.getBoolean(KEY_DOH_ENABLED, true)
        set(value) = prefs.edit().putBoolean(KEY_DOH_ENABLED, value).apply()

    var blockCategories: Set<BlockCategory>
        get() {
            val saved = prefs.getStringSet(KEY_BLOCK_CATEGORIES, null)
                ?: return BlockCategory.entries.toSet()
            return saved.mapNotNull { name ->
                try {
                    BlockCategory.valueOf(name)
                } catch (_: Exception) {
                    null
                }
            }.toSet()
        }
        set(value) = prefs.edit()
            .putStringSet(KEY_BLOCK_CATEGORIES, value.map { it.name }.toSet())
            .apply()

    var customBlockDomains: Set<String>
        get() = (prefs.getStringSet(KEY_CUSTOM_BLOCK, emptySet()) ?: emptySet()).toSet()
        set(value) = prefs.edit()
            .putStringSet(KEY_CUSTOM_BLOCK, value.map { NetUtils.normalizeDomain(it) }.filter { it.isNotEmpty() }.toSet())
            .apply()

    var customAllowDomains: Set<String>
        get() = (prefs.getStringSet(KEY_CUSTOM_ALLOW, emptySet()) ?: emptySet()).toSet()
        set(value) = prefs.edit()
            .putStringSet(KEY_CUSTOM_ALLOW, value.map { NetUtils.normalizeDomain(it) }.filter { it.isNotEmpty() }.toSet())
            .apply()

    var blockedPackages: Set<String>
        get() = (prefs.getStringSet(KEY_BLOCKED_APPS, emptySet()) ?: emptySet()).toSet()
        set(value) = prefs.edit().putStringSet(KEY_BLOCKED_APPS, value.toSet()).apply()

    var communityUpdatedAt: Long
        get() = prefs.getLong(KEY_COMMUNITY_UPDATED, 0L)
        set(value) = prefs.edit().putLong(KEY_COMMUNITY_UPDATED, value).apply()

    var communityDomainCount: Int
        get() = prefs.getInt(KEY_COMMUNITY_COUNT, 0)
        set(value) = prefs.edit().putInt(KEY_COMMUNITY_COUNT, value).apply()

    fun addCustomBlock(domain: String) {
        val norm = NetUtils.normalizeDomain(domain)
        if (norm.isEmpty()) return
        customBlockDomains = customBlockDomains + norm
        customAllowDomains = customAllowDomains - norm
    }

    fun removeCustomBlock(domain: String) {
        customBlockDomains = customBlockDomains - NetUtils.normalizeDomain(domain)
    }

    fun addCustomAllow(domain: String) {
        val norm = NetUtils.normalizeDomain(domain)
        if (norm.isEmpty()) return
        customAllowDomains = customAllowDomains + norm
        customBlockDomains = customBlockDomains - norm
    }

    fun removeCustomAllow(domain: String) {
        customAllowDomains = customAllowDomains - NetUtils.normalizeDomain(domain)
    }

    fun setAppBlocked(packageName: String, blocked: Boolean) {
        blockedPackages = if (blocked) {
            blockedPackages + packageName
        } else {
            blockedPackages - packageName
        }
    }

    // Known Wi-Fi SSID -> set of trusted BSSIDs & security types for Evil Twin detection
    fun getKnownWifiFingerprints(): Map<String, Pair<Set<String>, String>> {
        val raw = prefs.getString(KEY_WIFI_FINGERPRINTS, null) ?: return emptyMap()
        return try {
            val obj = JSONObject(raw)
            val result = mutableMapOf<String, Pair<Set<String>, String>>()
            val keys = obj.keys()
            while (keys.hasNext()) {
                val ssid = keys.next()
                val entry = obj.getJSONObject(ssid)
                val bssidsJson = entry.optJSONArray("bssids") ?: JSONArray()
                val bssids = mutableSetOf<String>()
                for (i in 0 until bssidsJson.length()) {
                    bssids.add(bssidsJson.getString(i))
                }
                val sec = entry.optString("security", "")
                result[ssid] = bssids to sec
            }
            result
        } catch (_: Exception) {
            emptyMap()
        }
    }

    fun recordWifiFingerprint(ssid: String, bssid: String, security: String) {
        if (ssid.isBlank() || ssid == "Unknown" || bssid.isBlank() || bssid == "02:00:00:00:00:00") return
        val current = getKnownWifiFingerprints().toMutableMap()
        val existing = current[ssid]
        val updatedBssids = (existing?.first ?: emptySet()) + bssid
        current[ssid] = updatedBssids to (existing?.second?.ifBlank { security } ?: security)
        val root = JSONObject()
        current.forEach { (k, v) ->
            val arr = JSONArray()
            v.first.forEach { arr.put(it) }
            root.put(k, JSONObject().put("bssids", arr).put("security", v.second))
        }
        prefs.edit().putString(KEY_WIFI_FINGERPRINTS, root.toString()).apply()
    }

    // Known LAN devices (keyed by IP) for unknown-device flagging & custom labels
    data class SavedLanDevice(val label: String, val trusted: Boolean, val firstSeenMs: Long)

    fun getSavedLanDevices(): Map<String, SavedLanDevice> {
        val raw = prefs.getString(KEY_LAN_DEVICES, null) ?: return emptyMap()
        return try {
            val obj = JSONObject(raw)
            val result = mutableMapOf<String, SavedLanDevice>()
            val keys = obj.keys()
            while (keys.hasNext()) {
                val ip = keys.next()
                val entry = obj.getJSONObject(ip)
                result[ip] = SavedLanDevice(
                    label = entry.optString("label", ""),
                    trusted = entry.optBoolean("trusted", false),
                    firstSeenMs = entry.optLong("firstSeen", 0L)
                )
            }
            result
        } catch (_: Exception) {
            emptyMap()
        }
    }

    fun saveLanDevice(ip: String, label: String, trusted: Boolean) {
        val current = getSavedLanDevices().toMutableMap()
        val existing = current[ip]
        current[ip] = SavedLanDevice(
            label = label,
            trusted = trusted,
            firstSeenMs = existing?.firstSeenMs ?: System.currentTimeMillis()
        )
        persistLanDevices(current)
    }

    fun markLanDeviceSeen(ip: String) {
        val current = getSavedLanDevices().toMutableMap()
        if (!current.containsKey(ip)) {
            current[ip] = SavedLanDevice("", false, System.currentTimeMillis())
            persistLanDevices(current)
        }
    }

    private fun persistLanDevices(map: Map<String, SavedLanDevice>) {
        val root = JSONObject()
        map.forEach { (ip, d) ->
            root.put(
                ip,
                JSONObject()
                    .put("label", d.label)
                    .put("trusted", d.trusted)
                    .put("firstSeen", d.firstSeenMs)
            )
        }
        prefs.edit().putString(KEY_LAN_DEVICES, root.toString()).apply()
    }

    companion object {
        private const val KEY_VPN_MODE = "vpn_mode"
        private const val KEY_DNS_RESOLVER = "dns_resolver"
        private const val KEY_DOH_ENABLED = "doh_enabled"
        private const val KEY_BLOCK_CATEGORIES = "block_categories"
        private const val KEY_CUSTOM_BLOCK = "custom_block_domains"
        private const val KEY_CUSTOM_ALLOW = "custom_allow_domains"
        private const val KEY_BLOCKED_APPS = "blocked_packages"
        private const val KEY_WIFI_FINGERPRINTS = "wifi_fingerprints"
        private const val KEY_LAN_DEVICES = "lan_devices"
        private const val KEY_COMMUNITY_UPDATED = "community_updated_at"
        private const val KEY_COMMUNITY_COUNT = "community_domain_count"
    }
}
