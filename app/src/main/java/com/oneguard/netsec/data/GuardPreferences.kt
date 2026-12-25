package com.oneguard.netsec.data

import android.content.Context
import android.content.SharedPreferences
import com.oneguard.netsec.util.NetUtils
import org.json.JSONArray
import org.json.JSONObject

class GuardPreferences(context: Context) {

    private val prefs: SharedPreferences =
        context.getSharedPreferences("oneguard_prefs", Context.MODE_PRIVATE)

    var themeMode: ThemeMode
        get() = try {
            ThemeMode.valueOf(prefs.getString(KEY_THEME_MODE, ThemeMode.DARK.name)!!)
        } catch (_: Exception) {
            ThemeMode.DARK
        }
        set(value) = prefs.edit().putString(KEY_THEME_MODE, value.name).apply()

    var alertsEnabled: Boolean
        get() = prefs.getBoolean(KEY_ALERTS_ENABLED, true)
        set(value) = prefs.edit().putBoolean(KEY_ALERTS_ENABLED, value).apply()

    var autoUpdateBlocklist: Boolean
        get() = prefs.getBoolean(KEY_AUTO_UPDATE_LIST, true)
        set(value) = prefs.edit().putBoolean(KEY_AUTO_UPDATE_LIST, value).apply()

    var aggressiveAdBlock: Boolean
        get() = prefs.getBoolean(KEY_AGGRESSIVE_ADBLOCK, false)
        set(value) = prefs.edit().putBoolean(KEY_AGGRESSIVE_ADBLOCK, value).apply()

    var blockHttpsSvcbBypass: Boolean
        get() = prefs.getBoolean(KEY_BLOCK_HTTPS_SVCB, true)
        set(value) = prefs.edit().putBoolean(KEY_BLOCK_HTTPS_SVCB, value).apply()

    var hedgedDohEnabled: Boolean
        get() = prefs.getBoolean(KEY_HEDGED_DOH, true)
        set(value) = prefs.edit().putBoolean(KEY_HEDGED_DOH, value).apply()

    var dotFallbackEnabled: Boolean
        get() = prefs.getBoolean(KEY_DOT_FALLBACK, true)
        set(value) = prefs.edit().putBoolean(KEY_DOT_FALLBACK, value).apply()

    var autoStartOnAppOpen: Boolean
        get() = prefs.getBoolean(KEY_AUTO_START_OPEN, true)
        set(value) = prefs.edit().putBoolean(KEY_AUTO_START_OPEN, value).apply()

    var autoStartOnBoot: Boolean
        get() = prefs.getBoolean(KEY_AUTO_BOOT, true)
        set(value) = prefs.edit().putBoolean(KEY_AUTO_BOOT, value).apply()

    var biometricLockEnabled: Boolean
        get() = prefs.getBoolean(KEY_BIOMETRIC_LOCK, false)
        set(value) = prefs.edit().putBoolean(KEY_BIOMETRIC_LOCK, value).apply()

    var screenshotShieldEnabled: Boolean
        get() = prefs.getBoolean(KEY_SCREENSHOT_SHIELD, false)
        set(value) = prefs.edit().putBoolean(KEY_SCREENSHOT_SHIELD, value).apply()

    var captiveAutoPauseEnabled: Boolean
        get() = prefs.getBoolean(KEY_CAPTIVE_AUTOPAUSE, true)
        set(value) = prefs.edit().putBoolean(KEY_CAPTIVE_AUTOPAUSE, value).apply()

    var networkProfile: NetworkProfile
        get() = try {
            NetworkProfile.valueOf(prefs.getString(KEY_PROFILE, NetworkProfile.AUTO.name)!!)
        } catch (_: Exception) {
            NetworkProfile.AUTO
        }
        set(value) = prefs.edit().putString(KEY_PROFILE, value.name).apply()

    var snoozeUntilMs: Long
        get() = prefs.getLong(KEY_SNOOZE_UNTIL, 0L)
        set(value) = prefs.edit().putLong(KEY_SNOOZE_UNTIL, value).apply()

    var dualLinkDownloadEnabled: Boolean
        get() = prefs.getBoolean(KEY_DUAL_LINK_DL, true)
        set(value) = prefs.edit().putBoolean(KEY_DUAL_LINK_DL, value).apply()

    var extraProFeedsEnabled: Boolean
        get() = prefs.getBoolean(KEY_EXTRA_PRO_FEEDS, true)
        set(value) = prefs.edit().putBoolean(KEY_EXTRA_PRO_FEEDS, value).apply()

    var realtimeAppScanEnabled: Boolean
        get() = prefs.getBoolean(KEY_REALTIME_APP_SCAN, true)
        set(value) = prefs.edit().putBoolean(KEY_REALTIME_APP_SCAN, value).apply()

    var postureAlertsEnabled: Boolean
        get() = prefs.getBoolean(KEY_POSTURE_ALERTS, true)
        set(value) = prefs.edit().putBoolean(KEY_POSTURE_ALERTS, value).apply()

    var lastFullScanAtMs: Long
        get() = prefs.getLong(KEY_LAST_FULL_SCAN, 0L)
        set(value) = prefs.edit().putLong(KEY_LAST_FULL_SCAN, value).apply()

    var shredMode: ShredMode
        get() = try {
            ShredMode.valueOf(prefs.getString(KEY_SHRED_MODE, ShredMode.DOD_3PASS.name)!!)
        } catch (_: Exception) {
            ShredMode.DOD_3PASS
        }
        set(value) = prefs.edit().putString(KEY_SHRED_MODE, value.name).apply()

    var optimizerProfile: OptimizerProfile
        get() = try {
            OptimizerProfile.valueOf(prefs.getString(KEY_OPTIMIZER_PROFILE, OptimizerProfile.BALANCED.name)!!)
        } catch (_: Exception) {
            OptimizerProfile.BALANCED
        }
        set(value) = prefs.edit().putString(KEY_OPTIMIZER_PROFILE, value.name).apply()

    var adaptiveSensitivity: AdaptiveSensitivity
        get() = try {
            AdaptiveSensitivity.valueOf(prefs.getString(KEY_ADAPTIVE_SENSITIVITY, AdaptiveSensitivity.BALANCED.name)!!)
        } catch (_: Exception) {
            AdaptiveSensitivity.BALANCED
        }
        set(value) = prefs.edit().putString(KEY_ADAPTIVE_SENSITIVITY, value.name).apply()

    var autoTrainEnabled: Boolean
        get() = prefs.getBoolean(KEY_AUTO_TRAIN, true)
        set(value) = prefs.edit().putBoolean(KEY_AUTO_TRAIN, value).apply()

    var adaptiveModelJson: String
        get() = prefs.getString(KEY_ADAPTIVE_MODEL_JSON, "").orEmpty()
        set(value) = prefs.edit().putString(KEY_ADAPTIVE_MODEL_JSON, value).apply()

    var vpnMode: VpnMode
        get() = try {
            VpnMode.valueOf(prefs.getString(KEY_VPN_MODE, VpnMode.DNS_SHIELD.name)!!)
        } catch (_: Exception) {
            VpnMode.DNS_SHIELD
        }
        set(value) = prefs.edit().putString(KEY_VPN_MODE, value.name).apply()

    var dnsResolver: DnsResolver
        get() = dnsResolvers.first()
        set(value) {
            dnsResolvers = listOf(value)
        }

    var dnsResolvers: List<DnsResolver>
        get() {
            val raw = prefs.getString(KEY_DNS_RESOLVERS, null)
            if (!raw.isNullOrBlank()) {
                val parsed = raw.split(',')
                    .mapNotNull { id ->
                        val trimmed = id.trim()
                        DnsResolver.entries.firstOrNull { it.id == trimmed }
                    }
                    .distinct()
                if (parsed.isNotEmpty()) return parsed
            }
            val legacy = DnsResolver.fromId(prefs.getString(KEY_DNS_RESOLVER, DnsResolver.CLOUDFLARE_SEC.id))
            return listOf(legacy)
        }
        set(value) {
            val safe = value.distinct().ifEmpty { listOf(DnsResolver.CLOUDFLARE_SEC) }
            prefs.edit()
                .putString(KEY_DNS_RESOLVERS, safe.joinToString(",") { it.id })
                .putString(KEY_DNS_RESOLVER, safe.first().id)
                .apply()
        }

    fun toggleDnsResolver(resolver: DnsResolver): Boolean {
        val current = dnsResolvers.toMutableList()
        return if (resolver in current) {
            if (current.size <= 1) {
                false // always keep at least 1 upstream resolver active
            } else {
                current.remove(resolver)
                dnsResolvers = current
                true
            }
        } else {
            current.add(resolver)
            dnsResolvers = current
            true
        }
    }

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
            .putStringSet(
                KEY_CUSTOM_BLOCK,
                value.map { NetUtils.normalizeDomain(it) }.filter { it.isNotEmpty() }.toSet()
            )
            .apply()

    var customAllowDomains: Set<String>
        get() = (prefs.getStringSet(KEY_CUSTOM_ALLOW, emptySet()) ?: emptySet()).toSet()
        set(value) = prefs.edit()
            .putStringSet(
                KEY_CUSTOM_ALLOW,
                value.map { NetUtils.normalizeDomain(it) }.filter { it.isNotEmpty() }.toSet()
            )
            .apply()

    var blockedPackages: Set<String>
        get() = (prefs.getStringSet(KEY_BLOCKED_APPS, emptySet()) ?: emptySet()).toSet()
        set(value) = prefs.edit().putStringSet(KEY_BLOCKED_APPS, value.toSet()).apply()

    var bypassedPackages: Set<String>
        get() = (prefs.getStringSet(KEY_BYPASSED_APPS, emptySet()) ?: emptySet()).toSet()
        set(value) = prefs.edit().putStringSet(KEY_BYPASSED_APPS, value.toSet()).apply()

    var communityUpdatedAt: Long
        get() = prefs.getLong(KEY_COMMUNITY_UPDATED, 0L)
        set(value) = prefs.edit().putLong(KEY_COMMUNITY_UPDATED, value).apply()

    var communityDomainCount: Int
        get() = prefs.getInt(KEY_COMMUNITY_COUNT, 0)
        set(value) = prefs.edit().putInt(KEY_COMMUNITY_COUNT, value).apply()

    var cumulativeQueries: Long
        get() = prefs.getLong(KEY_CUMULATIVE_QUERIES, 0L)
        set(value) = prefs.edit().putLong(KEY_CUMULATIVE_QUERIES, value).apply()

    var cumulativeBlocked: Long
        get() = prefs.getLong(KEY_CUMULATIVE_BLOCKED, 0L)
        set(value) = prefs.edit().putLong(KEY_CUMULATIVE_BLOCKED, value).apply()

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
        if (blocked) {
            bypassedPackages = bypassedPackages - packageName
        }
    }

    fun setAppBypassed(packageName: String, bypassed: Boolean) {
        bypassedPackages = if (bypassed) {
            bypassedPackages + packageName
        } else {
            bypassedPackages - packageName
        }
        if (bypassed) {
            blockedPackages = blockedPackages - packageName
        }
    }

    fun exportBackupJson(): String {
        val root = JSONObject()
        root.put("version", 3)
        root.put("vpnMode", vpnMode.name)
        root.put("dnsResolver", dnsResolver.id)
        root.put("dnsResolvers", JSONArray(dnsResolvers.map { it.id }))
        root.put("dohEnabled", dohEnabled)
        root.put("alertsEnabled", alertsEnabled)
        root.put("autoUpdateBlocklist", autoUpdateBlocklist)
        root.put("aggressiveAdBlock", aggressiveAdBlock)
        root.put("blockHttpsSvcbBypass", blockHttpsSvcbBypass)
        root.put("categories", JSONArray(blockCategories.map { it.name }))
        root.put("customBlock", JSONArray(customBlockDomains.sorted()))
        root.put("customAllow", JSONArray(customAllowDomains.sorted()))
        root.put("blockedPackages", JSONArray(blockedPackages.sorted()))
        root.put("bypassedPackages", JSONArray(bypassedPackages.sorted()))
        return root.toString(2)
    }

    fun importBackupJson(rawJson: String): Result<String> {
        return try {
            val obj = JSONObject(rawJson.trim())
            obj.optString("vpnMode").takeIf { it.isNotBlank() }?.let {
                try { vpnMode = VpnMode.valueOf(it) } catch (_: Exception) {}
            }
            val multiArr = obj.optJSONArray("dnsResolvers")
            if (multiArr != null && multiArr.length() > 0) {
                val restored = mutableListOf<DnsResolver>()
                for (i in 0 until multiArr.length()) {
                    val id = multiArr.optString(i).trim()
                    DnsResolver.entries.firstOrNull { it.id == id }?.let { restored.add(it) }
                }
                if (restored.isNotEmpty()) dnsResolvers = restored
            } else {
                obj.optString("dnsResolver").takeIf { it.isNotBlank() }?.let {
                    dnsResolver = DnsResolver.fromId(it)
                }
            }
            if (obj.has("dohEnabled")) dohEnabled = obj.optBoolean("dohEnabled", dohEnabled)
            if (obj.has("alertsEnabled")) alertsEnabled = obj.optBoolean("alertsEnabled", alertsEnabled)
            if (obj.has("autoUpdateBlocklist")) autoUpdateBlocklist = obj.optBoolean("autoUpdateBlocklist", autoUpdateBlocklist)
            if (obj.has("aggressiveAdBlock")) aggressiveAdBlock = obj.optBoolean("aggressiveAdBlock", aggressiveAdBlock)
            if (obj.has("blockHttpsSvcbBypass")) blockHttpsSvcbBypass = obj.optBoolean("blockHttpsSvcbBypass", blockHttpsSvcbBypass)

            obj.optJSONArray("categories")?.let { arr ->
                val cats = mutableSetOf<BlockCategory>()
                for (i in 0 until arr.length()) {
                    try { cats.add(BlockCategory.valueOf(arr.getString(i))) } catch (_: Exception) {}
                }
                if (cats.isNotEmpty()) blockCategories = cats
            }

            fun readSet(key: String): Set<String>? {
                val arr = obj.optJSONArray(key) ?: return null
                val out = mutableSetOf<String>()
                for (i in 0 until arr.length()) {
                    val v = arr.optString(i).trim()
                    if (v.isNotEmpty()) out.add(v)
                }
                return out
            }

            val blk = readSet("customBlock")
            val alw = readSet("customAllow")
            val apps = readSet("blockedPackages")
            val bypassed = readSet("bypassedPackages")
            if (blk != null) customBlockDomains = blk
            if (alw != null) customAllowDomains = alw
            if (apps != null) blockedPackages = apps
            if (bypassed != null) bypassedPackages = bypassed

            Result.success(
                "Restored ${blk?.size ?: 0} block rules, ${alw?.size ?: 0} allow rules, ${apps?.size ?: 0} blocked, ${bypassed?.size ?: 0} allowed apps."
            )
        } catch (e: Exception) {
            Result.failure(IllegalArgumentException("Invalid backup JSON: ${e.message}"))
        }
    }

    fun getScanHistoryJson(): String = prefs.getString(KEY_SCAN_HISTORY, "[]") ?: "[]"

    fun setScanHistoryJson(json: String) {
        prefs.edit().putString(KEY_SCAN_HISTORY, json).apply()
    }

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
        private const val KEY_THEME_MODE = "theme_mode"
        private const val KEY_ALERTS_ENABLED = "alerts_enabled"
        private const val KEY_AUTO_UPDATE_LIST = "auto_update_blocklist"
        private const val KEY_AGGRESSIVE_ADBLOCK = "aggressive_adblock"
        private const val KEY_BLOCK_HTTPS_SVCB = "block_https_svcb"
        private const val KEY_VPN_MODE = "vpn_mode"
        private const val KEY_DNS_RESOLVER = "dns_resolver"
        private const val KEY_DNS_RESOLVERS = "dns_resolvers_multi"
        private const val KEY_DOH_ENABLED = "doh_enabled"
        private const val KEY_BLOCK_CATEGORIES = "block_categories"
        private const val KEY_CUSTOM_BLOCK = "custom_block_domains"
        private const val KEY_CUSTOM_ALLOW = "custom_allow_domains"
        private const val KEY_BLOCKED_APPS = "blocked_packages"
        private const val KEY_BYPASSED_APPS = "bypassed_packages"
        private const val KEY_WIFI_FINGERPRINTS = "wifi_fingerprints"
        private const val KEY_LAN_DEVICES = "lan_devices"
        private const val KEY_COMMUNITY_UPDATED = "community_updated_at"
        private const val KEY_COMMUNITY_COUNT = "community_domain_count"
        private const val KEY_CUMULATIVE_QUERIES = "cumulative_queries"
        private const val KEY_CUMULATIVE_BLOCKED = "cumulative_blocked"
        private const val KEY_SCAN_HISTORY = "scan_history_json"
        private const val KEY_HEDGED_DOH = "hedged_doh"
        private const val KEY_DOT_FALLBACK = "dot_fallback"
        private const val KEY_AUTO_START_OPEN = "auto_start_open"
        private const val KEY_AUTO_BOOT = "auto_start_boot"
        private const val KEY_BIOMETRIC_LOCK = "biometric_lock"
        private const val KEY_SCREENSHOT_SHIELD = "screenshot_shield"
        private const val KEY_CAPTIVE_AUTOPAUSE = "captive_autopause"
        private const val KEY_PROFILE = "network_profile"
        private const val KEY_SNOOZE_UNTIL = "snooze_until_ms"
        private const val KEY_DUAL_LINK_DL = "dual_link_download"
        private const val KEY_EXTRA_PRO_FEEDS = "extra_pro_feeds"
        private const val KEY_REALTIME_APP_SCAN = "realtime_app_scan"
        private const val KEY_POSTURE_ALERTS = "posture_alerts"
        private const val KEY_LAST_FULL_SCAN = "last_full_scan_ms"
        private const val KEY_SHRED_MODE = "shred_mode"
        private const val KEY_OPTIMIZER_PROFILE = "optimizer_profile"
        private const val KEY_ADAPTIVE_SENSITIVITY = "adaptive_sensitivity"
        private const val KEY_AUTO_TRAIN = "auto_train_enabled"
        private const val KEY_ADAPTIVE_MODEL_JSON = "adaptive_model_json"
    }
}
