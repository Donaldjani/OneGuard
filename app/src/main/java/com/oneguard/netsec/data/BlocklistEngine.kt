package com.oneguard.netsec.data

import android.content.Context
import com.oneguard.netsec.util.NetUtils
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.atomic.AtomicReference

data class BlockDecision(
    val blocked: Boolean,
    val source: RuleSource,
    val reason: String
)

class BlocklistEngine(
    private val context: Context? = null
) {
    private val customAllowRef = AtomicReference<Set<String>>(emptySet())
    private val customBlockRef = AtomicReference<Set<String>>(emptySet())
    private val enabledCategoriesRef = AtomicReference<Set<BlockCategory>>(BlockCategory.entries.toSet())
    private val communityDomainsRef = AtomicReference<Set<String>>(emptySet())

    init {
        loadCachedCommunityList()
    }

    fun syncConfig(
        customAllow: Set<String>,
        customBlock: Set<String>,
        enabledCategories: Set<BlockCategory>
    ) {
        customAllowRef.set(customAllow.map { NetUtils.normalizeDomain(it) }.toSet())
        customBlockRef.set(customBlock.map { NetUtils.normalizeDomain(it) }.toSet())
        enabledCategoriesRef.set(enabledCategories.toSet())
    }

    fun evaluate(rawDomain: String): BlockDecision {
        val domain = NetUtils.normalizeDomain(rawDomain)
        if (domain.isEmpty()) {
            return BlockDecision(false, RuleSource.ALLOWED, "Empty domain")
        }

        // Custom allowlist always wins so users can unbreak any site immediately
        if (matchesDomainSet(domain, customAllowRef.get())) {
            return BlockDecision(false, RuleSource.CUSTOM_ALLOW, "Custom allow rule")
        }

        // Custom blocklist
        if (matchesDomainSet(domain, customBlockRef.get())) {
            return BlockDecision(true, RuleSource.CUSTOM_BLOCK, "Custom block rule")
        }

        val enabled = enabledCategoriesRef.get()

        if (BlockCategory.MALWARE in enabled && matchesDomainSet(domain, MALWARE_DOMAINS)) {
            return BlockDecision(true, RuleSource.BUILTIN_MALWARE, "Malware / phishing blocklist")
        }
        if (BlockCategory.ADS in enabled && matchesDomainSet(domain, AD_DOMAINS)) {
            return BlockDecision(true, RuleSource.BUILTIN_ADS, "Ad network blocklist")
        }
        if (BlockCategory.TRACKERS in enabled && matchesDomainSet(domain, TRACKER_DOMAINS)) {
            return BlockDecision(true, RuleSource.BUILTIN_TRACKERS, "Tracker / analytics blocklist")
        }
        if (BlockCategory.TELEMETRY in enabled && matchesDomainSet(domain, TELEMETRY_DOMAINS)) {
            return BlockDecision(true, RuleSource.BUILTIN_TELEMETRY, "Device telemetry blocklist")
        }
        if ((BlockCategory.ADS in enabled || BlockCategory.MALWARE in enabled) &&
            matchesDomainSet(domain, communityDomainsRef.get())
        ) {
            return BlockDecision(true, RuleSource.COMMUNITY, "Community hosts blocklist")
        }

        return BlockDecision(false, RuleSource.ALLOWED, "Allowed")
    }

    fun builtinCount(): Int =
        MALWARE_DOMAINS.size + AD_DOMAINS.size + TRACKER_DOMAINS.size + TELEMETRY_DOMAINS.size

    fun communityCount(): Int = communityDomainsRef.get().size

    suspend fun refreshCommunityList(maxDomains: Int = 25000): Result<Int> =
        withContext(Dispatchers.IO) {
            val ctx = context ?: return@withContext Result.failure(IllegalStateException("No context"))
            var conn: HttpURLConnection? = null
            try {
                val url = URL(COMMUNITY_HOSTS_URL)
                conn = (url.openConnection() as HttpURLConnection).apply {
                    connectTimeout = 10000
                    readTimeout = 15000
                    requestMethod = "GET"
                    setRequestProperty("User-Agent", "OneGuard/1.0 Android")
                }
                if (conn.responseCode !in 200..299) {
                    return@withContext Result.failure(
                        IllegalStateException("HTTP ${conn.responseCode} fetching blocklist")
                    )
                }
                val parsed = LinkedHashSet<String>()
                BufferedReader(InputStreamReader(conn.inputStream)).use { reader ->
                    var line = reader.readLine()
                    while (line != null && parsed.size < maxDomains) {
                        val trimmed = line.substringBefore('#').trim()
                        if (trimmed.startsWith("0.0.0.0 ") || trimmed.startsWith("127.0.0.1 ")) {
                            val parts = trimmed.split(Regex("\\s+"))
                            if (parts.size >= 2) {
                                val host = NetUtils.normalizeDomain(parts[1])
                                if (host.contains('.') &&
                                    host != "localhost" &&
                                    host != "localhost.localdomain" &&
                                    host != "local" &&
                                    host != "broadcasthost" &&
                                    !host.startsWith("0.0.0.0")
                                ) {
                                    parsed.add(host)
                                }
                            }
                        }
                        line = reader.readLine()
                    }
                }
                val file = File(ctx.filesDir, COMMUNITY_FILE_NAME)
                file.writeText(parsed.joinToString("\n"))
                communityDomainsRef.set(parsed)
                Result.success(parsed.size)
            } catch (e: Exception) {
                Result.failure(e)
            } finally {
                conn?.disconnect()
            }
        }

    private fun loadCachedCommunityList() {
        val ctx = context ?: return
        val file = File(ctx.filesDir, COMMUNITY_FILE_NAME)
        if (!file.exists()) return
        try {
            val loaded = file.readLines().mapNotNull {
                val norm = NetUtils.normalizeDomain(it)
                norm.ifEmpty { null }
            }.toSet()
            communityDomainsRef.set(loaded)
        } catch (_: Exception) {
            // Ignore corrupt cache safely
        }
    }

    private fun matchesDomainSet(domain: String, set: Set<String>): Boolean {
        if (set.isEmpty()) return false
        var candidate = domain
        while (true) {
            if (candidate in set) return true
            val dot = candidate.indexOf('.')
            if (dot < 0 || dot + 1 >= candidate.length) return false
            candidate = candidate.substring(dot + 1)
        }
    }

    companion object {
        private const val COMMUNITY_FILE_NAME = "community_blocklist.txt"
        private const val COMMUNITY_HOSTS_URL =
            "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"

        // High-signal built-in domains covering malware tests, cryptominers, ads, trackers, telemetry
        val MALWARE_DOMAINS = setOf(
            "coinhive.com",
            "coin-hive.com",
            "cnhv.co",
            "cryptoloot.pro",
            "crypto-loot.com",
            "jsecoin.com",
            "minero.cc",
            "webmine.cz",
            "webminepool.com",
            "authedmine.com",
            "ppoi.org",
            "coinimp.com",
            "monerominer.rocks",
            "malware.testing.google.test",
            "ianfette.org",
            "amtso.org",
            "eicar.org",
            "phishing.testcategory.com",
            "malware.wicar.org",
            "testsafebrowsing.appspot.com",
            "popcash.net",
            "propellerads.com",
            "propellerclick.com",
            "exoclick.com",
            "juicyads.com",
            "trafficjunky.net",
            "clickadu.com",
            "hilltopads.net",
            "adsterra.com",
            "highperformanceformat.com",
            "onclickads.net",
            "onclickmax.com",
            "deloton.com",
            "pushwoosh.com",
            "pushcrew.com",
            "syndication.exdynsrv.com"
        )

        val AD_DOMAINS = setOf(
            "doubleclick.net",
            "googlesyndication.com",
            "googleadservices.com",
            "adservice.google.com",
            "pagead2.googlesyndication.com",
            "tpc.googlesyndication.com",
            "admob.com",
            "ads.youtube.com",
            "ads.tiktok.com",
            "analytics.tiktok.com",
            "ads.twitter.com",
            "ads-api.twitter.com",
            "ads.facebook.com",
            "an.facebook.com",
            "adnxs.com",
            "rubiconproject.com",
            "pubmatic.com",
            "openx.net",
            "criteo.com",
            "criteo.net",
            "taboola.com",
            "outbrain.com",
            "revcontent.com",
            "mgid.com",
            "applovin.com",
            "applvn.com",
            "unityads.unity3d.com",
            "ironsrc.com",
            "supersonicads.com",
            "vungle.com",
            "chartboost.com",
            "inmobi.com",
            "mopub.com",
            "smaato.net",
            "fyber.com",
            "tapjoy.com",
            "adcolony.com",
            "amazon-adsystem.com",
            "media.net",
            "bidswitch.net",
            "casalemedia.com",
            "indexexchange.com",
            "advertising.com",
            "adsrvr.org",
            "adform.net",
            "smartadserver.com",
            "yieldmo.com",
            "33across.com",
            "triplelift.com",
            "teads.tv",
            "spotxchange.com",
            "popads.net",
            "adcash.com",
            "zeroredirect.com",
            "ads.yahoo.com",
            "advertising.yahoo.com",
            "ads.pinterest.com",
            "ads.linkedin.com",
            "ads.reddit.com",
            "ad.doubleclick.net",
            "m.doubleclick.net",
            "static.doubleclick.net",
            "stats.g.doubleclick.net",
            "s0.2mdn.net",
            "pangle.io",
            "pangleglobal.com",
            "mbridge.com",
            "mintegral.com",
            "startappservice.com"
        )

        val TRACKER_DOMAINS = setOf(
            "google-analytics.com",
            "ssl.google-analytics.com",
            "www.google-analytics.com",
            "googletagmanager.com",
            "googletagservices.com",
            "scorecardresearch.com",
            "sb.scorecardresearch.com",
            "quantserve.com",
            "quantcount.com",
            "mixpanel.com",
            "api.mixpanel.com",
            "amplitude.com",
            "api.amplitude.com",
            "api2.amplitude.com",
            "segment.io",
            "api.segment.io",
            "segment.com",
            "hotjar.com",
            "static.hotjar.com",
            "vars.hotjar.com",
            "fullstory.com",
            "mouseflow.com",
            "crazyegg.com",
            "luckyorange.com",
            "clarity.ms",
            "appsflyer.com",
            "t.appsflyer.com",
            "attr.appsflyer.com",
            "adjust.com",
            "app.adjust.com",
            "branch.io",
            "api.branch.io",
            "api2.branch.io",
            "kochava.com",
            "singular.net",
            "tenjin.io",
            "flurry.com",
            "data.flurry.com",
            "braze.com",
            "clevertap.com",
            "moengage.com",
            "onesignal.com",
            "bugsnag.com",
            "chartbeat.com",
            "chartbeat.net",
            "omtrdc.net",
            "2o7.net",
            "demdex.net",
            "everesttech.net",
            "bluekai.com",
            "krxd.net",
            "rlcdn.com",
            "tapad.com",
            "addthis.com",
            "sharethis.com",
            "pixel.facebook.com",
            "tr.facebook.com",
            "connect.facebook.net",
            "graph.instagram.com",
            "bat.bing.com",
            "mc.yandex.ru",
            "metrika.yandex.ru",
            "log-va.tiktokv.com",
            "mon-va.tiktokv.com",
            "analytics.twitter.com",
            "t.co"
        )

        val TELEMETRY_DOMAINS = setOf(
            "telemetry.microsoft.com",
            "vortex.data.microsoft.com",
            "vortex-win.data.microsoft.com",
            "settings-win.data.microsoft.com",
            "watson.telemetry.microsoft.com",
            "events.data.microsoft.com",
            "mobile.events.data.microsoft.com",
            "app-measurement.com",
            "firebaselogging-pa.googleapis.com",
            "crashlyticsreports-pa.googleapis.com",
            "firebase-settings.crashlytics.com",
            "logs.netflix.com",
            "ichnaea.netflix.com",
            "events.redditmedia.com",
            "metrics.icloud.com",
            "xp.apple.com",
            "samsungcloudsolution.com",
            "nmetrics.samsung.com",
            "tracking.miui.com",
            "data.mistat.xiaomi.com",
            "data.mistat.intl.xiaomi.com",
            "analytics.oneplus.net",
            "open.oneplus.net",
            "feedback.oneplus.com",
            "telemetry.mozilla.org",
            "incoming.telemetry.mozilla.org",
            "client-telemetry.uber.com",
            "log.spotify.com",
            "spclient.wg.spotify.com",
            "ads-fa.spotify.com",
            "analytics.s3.amazonaws.com",
            "fls-na.amazon.com",
            "device-metrics-us.amazon.com",
            "device-metrics-us-2.amazon.com",
            "mads.amazon-adsystem.com",
            "data.hicloud.com",
            "metrics.data.hicloud.com",
            "logbak.hicloud.com",
            "applog.snssdk.com",
            "i.snssdk.com"
        )
    }
}
