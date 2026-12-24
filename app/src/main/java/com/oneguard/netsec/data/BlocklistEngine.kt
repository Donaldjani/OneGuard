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
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

data class BlockDecision(
    val blocked: Boolean,
    val source: RuleSource,
    val reason: String
)

/**
 * Multi-layer autonomous ad, tracker, telemetry, and malware blocking engine:
 * 1. Custom allowlist (always wins)
 * 2. Safe banking/auth allowlist (prevents Aggressive mode false positives)
 * 3. Custom blocklist
 * 4. Built-in high-signal curated domain sets (malware, ads, trackers, telemetry)
 * 5. Multi-source community hosts feed (StevenBlack + AdAway + Peter Lowe's Adlist)
 * 6. Optional Aggressive heuristic regex engine blocking ad/telemetry/tracker subdomains
 */
class BlocklistEngine(
    private val context: Context? = null
) {
    private val customAllowRef = AtomicReference<Set<String>>(emptySet())
    private val customBlockRef = AtomicReference<Set<String>>(emptySet())
    private val enabledCategoriesRef = AtomicReference<Set<BlockCategory>>(BlockCategory.entries.toSet())
    private val communityDomainsRef = AtomicReference<Set<String>>(emptySet())
    private val aggressiveRef = AtomicBoolean(false)

    init {
        loadCachedCommunityList()
    }

    fun syncConfig(
        customAllow: Set<String>,
        customBlock: Set<String>,
        enabledCategories: Set<BlockCategory>,
        aggressiveAdBlock: Boolean = false
    ) {
        customAllowRef.set(customAllow.map { NetUtils.normalizeDomain(it) }.toSet())
        customBlockRef.set(customBlock.map { NetUtils.normalizeDomain(it) }.toSet())
        enabledCategoriesRef.set(enabledCategories.toSet())
        aggressiveRef.set(aggressiveAdBlock)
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
        if ((BlockCategory.ADS in enabled || BlockCategory.MALWARE in enabled || BlockCategory.TRACKERS in enabled) &&
            matchesDomainSet(domain, communityDomainsRef.get())
        ) {
            return BlockDecision(true, RuleSource.COMMUNITY, "Autonomous multi-feed blocklist")
        }

        // Layer 6: Aggressive heuristic subdomain blocking (protects against fresh/rotating ad hosts)
        if (aggressiveRef.get() &&
            (BlockCategory.ADS in enabled || BlockCategory.TRACKERS in enabled || BlockCategory.TELEMETRY in enabled) &&
            !matchesDomainSet(domain, SAFE_ESSENTIAL_DOMAINS)
        ) {
            if (AGGRESSIVE_AD_REGEX.containsMatchIn(domain)) {
                return BlockDecision(true, RuleSource.BUILTIN_ADS, "Aggressive ad/tracker heuristic")
            }
        }

        return BlockDecision(false, RuleSource.ALLOWED, "Allowed")
    }

    fun builtinCount(): Int =
        MALWARE_DOMAINS.size + AD_DOMAINS.size + TRACKER_DOMAINS.size + TELEMETRY_DOMAINS.size

    fun communityCount(): Int = communityDomainsRef.get().size

    fun shouldAutoRefresh(lastUpdatedMs: Long, maxAgeMs: Long = 24 * 60 * 60 * 1000L): Boolean {
        if (communityDomainsRef.get().isEmpty()) return true
        return System.currentTimeMillis() - lastUpdatedMs >= maxAgeMs
    }

    /**
     * Fetches and merges multiple reputable open-source hosts/domain feeds into one deduplicated cache.
     * Succeeds as long as at least one feed responds.
     */
    suspend fun refreshCommunityList(maxDomains: Int = 45000): Result<Int> =
        withContext(Dispatchers.IO) {
            val ctx = context ?: return@withContext Result.failure(IllegalStateException("No context"))
            val parsed = LinkedHashSet<String>()
            var sourcesSucceeded = 0
            var lastError: Exception? = null

            for (feed in COMMUNITY_FEEDS) {
                if (parsed.size >= maxDomains) break
                var conn: HttpURLConnection? = null
                try {
                    val url = URL(feed.url)
                    conn = (url.openConnection() as HttpURLConnection).apply {
                        connectTimeout = 9000
                        readTimeout = 14000
                        requestMethod = "GET"
                        setRequestProperty("User-Agent", "OneGuard/1.1 Android")
                    }
                    if (conn.responseCode !in 200..299) {
                        lastError = IllegalStateException("${feed.name}: HTTP ${conn.responseCode}")
                        continue
                    }
                    BufferedReader(InputStreamReader(conn.inputStream)).use { reader ->
                        var line = reader.readLine()
                        while (line != null && parsed.size < maxDomains) {
                            val host = parseHostsOrDomainLine(line)
                            if (host != null && !matchesDomainSet(host, SAFE_ESSENTIAL_DOMAINS)) {
                                parsed.add(host)
                            }
                            line = reader.readLine()
                        }
                    }
                    sourcesSucceeded++
                } catch (e: Exception) {
                    lastError = e
                } finally {
                    conn?.disconnect()
                }
            }

            if (sourcesSucceeded == 0 || parsed.isEmpty()) {
                return@withContext Result.failure(
                    lastError ?: IllegalStateException("All blocklist feeds unreachable")
                )
            }

            try {
                val file = File(ctx.filesDir, COMMUNITY_FILE_NAME)
                file.writeText(parsed.joinToString("\n"))
                communityDomainsRef.set(parsed)
                Result.success(parsed.size)
            } catch (e: Exception) {
                Result.failure(e)
            }
        }

    internal fun parseHostsOrDomainLine(rawLine: String): String? {
        val trimmed = rawLine.substringBefore('#').trim()
        if (trimmed.isEmpty()) return null
        val candidate = when {
            trimmed.startsWith("0.0.0.0 ") || trimmed.startsWith("127.0.0.1 ") ->
                trimmed.split(Regex("\\s+")).getOrNull(1)
            trimmed.startsWith("||") && trimmed.endsWith("^") ->
                trimmed.removePrefix("||").removeSuffix("^")
            !trimmed.contains(' ') && !trimmed.contains('\t') && trimmed.contains('.') ->
                trimmed
            else -> null
        } ?: return null

        val host = NetUtils.normalizeDomain(candidate)
        if (!host.contains('.') || host.length < 4 || host.startsWith("0.0.0.0") ||
            host == "localhost" || host == "localhost.localdomain" ||
            host == "local" || host == "broadcasthost" || host.contains('*')
        ) {
            return null
        }
        return host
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

    data class FeedSource(val name: String, val url: String)

    companion object {
        private const val COMMUNITY_FILE_NAME = "community_blocklist.txt"

        val COMMUNITY_FEEDS = listOf(
            FeedSource("AdAway", "https://adaway.org/hosts.txt"),
            FeedSource("StevenBlack", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"),
            FeedSource("HaGeZi Multi-Light", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/light.txt"),
            FeedSource("HaGeZi Multi-Pro", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/pro.txt"),
            FeedSource("OISD Big", "https://big.oisd.nl/domainswild")
        )

        // Heuristic patterns catching newly-rotated ad, analytics, and telemetry subdomains
        val AGGRESSIVE_AD_REGEX = Regex(
            "(^|\\.)(ad\\d*|ads\\d*|adserv(er|ice)?|pagead\\d*|popads?|popunder|banner(s)?|pixel|beacon|telemetry|crashlytics|tracker(s)?|tracking|metrics|analytics|log(s)?-?[a-z0-9]*|stats?\\d*|doubleclick|syndication)\\."
        )

        // Critical essentials never blocked by aggressive heuristics or community feeds
        val SAFE_ESSENTIAL_DOMAINS = setOf(
            "googleapis.com",
            "gstatic.com",
            "accounts.google.com",
            "play.google.com",
            "android.com",
            "npci.org.in",
            "bhimupi.org.in",
            "onlinesbi.sbi",
            "hdfcbank.com",
            "icicibank.com",
            "axisbank.com",
            "paytm.com",
            "phonepe.com",
            "razorpay.com",
            "whatsapp.net",
            "whatsapp.com",
            "cloudflare-dns.com",
            "quad9.net",
            "dns.google",
            "github.com",
            "githubusercontent.com"
        )

        val MALWARE_DOMAINS = setOf(
            "coinhive.com", "coin-hive.com", "cnhv.co", "cryptoloot.pro", "crypto-loot.com",
            "jsecoin.com", "minero.cc", "webmine.cz", "webminepool.com", "authedmine.com",
            "ppoi.org", "coinimp.com", "monerominer.rocks", "malware.testing.google.test",
            "ianfette.org", "amtso.org", "eicar.org", "phishing.testcategory.com",
            "malware.wicar.org", "testsafebrowsing.appspot.com", "popcash.net",
            "propellerads.com", "propellerclick.com", "exoclick.com", "juicyads.com",
            "trafficjunky.net", "clickadu.com", "hilltopads.net", "adsterra.com",
            "highperformanceformat.com", "onclickads.net", "onclickmax.com", "deloton.com",
            "pushwoosh.com", "pushcrew.com", "syndication.exdynsrv.com",
            "shorte.st", "adf.ly", "ouo.io", "linkvertise.com"
        )

        val AD_DOMAINS = setOf(
            "doubleclick.net", "googlesyndication.com", "googleadservices.com",
            "adservice.google.com", "pagead2.googlesyndication.com", "tpc.googlesyndication.com",
            "admob.com", "ads.youtube.com", "ads.tiktok.com", "analytics.tiktok.com",
            "ads.twitter.com", "ads-api.twitter.com", "ads.facebook.com", "an.facebook.com",
            "adnxs.com", "rubiconproject.com", "pubmatic.com", "openx.net",
            "criteo.com", "criteo.net", "taboola.com", "outbrain.com", "revcontent.com",
            "mgid.com", "applovin.com", "applvn.com", "unityads.unity3d.com",
            "ironsrc.com", "supersonicads.com", "vungle.com", "chartboost.com",
            "inmobi.com", "mopub.com", "smaato.net", "fyber.com", "tapjoy.com",
            "adcolony.com", "amazon-adsystem.com", "media.net", "bidswitch.net",
            "casalemedia.com", "indexexchange.com", "advertising.com", "adsrvr.org",
            "adform.net", "smartadserver.com", "yieldmo.com", "33across.com",
            "triplelift.com", "teads.tv", "spotxchange.com", "popads.net", "adcash.com",
            "zeroredirect.com", "ads.yahoo.com", "advertising.yahoo.com", "ads.pinterest.com",
            "ads.linkedin.com", "ads.reddit.com", "ad.doubleclick.net", "m.doubleclick.net",
            "static.doubleclick.net", "stats.g.doubleclick.net", "s0.2mdn.net",
            "pangle.io", "pangleglobal.com", "mbridge.com", "mintegral.com",
            "startappservice.com", "adcolony.com", "unity3d.com", "bidvertiser.com",
            // Additional high-volume mobile/India app ad networks
            "ads.inmobi.com", "config.inmobi.com", "i.l.inmobicdn.net",
            "ad.flipkart.com", "ads.amazon.in", "adgebra.co.in", "colombiaonline.com",
            "ade.clmbtech.com", "timesinternet.in", "affise.com", "pokkt.com",
            "glance.inmobi.com", "smartnews-ads.com", "bytemod.com", "pangolin-sdk-toutiao.com",
            "ads.heytapmobi.com", "data.ads.oppomobile.com", "adx.ads.oppomobile.com"
        )

        val TRACKER_DOMAINS = setOf(
            "google-analytics.com", "ssl.google-analytics.com", "www.google-analytics.com",
            "googletagmanager.com", "googletagservices.com", "scorecardresearch.com",
            "sb.scorecardresearch.com", "quantserve.com", "quantcount.com", "mixpanel.com",
            "api.mixpanel.com", "amplitude.com", "api.amplitude.com", "api2.amplitude.com",
            "segment.io", "api.segment.io", "segment.com", "hotjar.com", "static.hotjar.com",
            "vars.hotjar.com", "fullstory.com", "mouseflow.com", "crazyegg.com",
            "luckyorange.com", "clarity.ms", "appsflyer.com", "t.appsflyer.com",
            "attr.appsflyer.com", "adjust.com", "app.adjust.com", "branch.io",
            "api.branch.io", "api2.branch.io", "kochava.com", "singular.net", "tenjin.io",
            "flurry.com", "data.flurry.com", "braze.com", "clevertap.com", "moengage.com",
            "onesignal.com", "bugsnag.com", "chartbeat.com", "chartbeat.net", "omtrdc.net",
            "2o7.net", "demdex.net", "everesttech.net", "bluekai.com", "krxd.net",
            "rlcdn.com", "tapad.com", "addthis.com", "sharethis.com", "pixel.facebook.com",
            "tr.facebook.com", "connect.facebook.net", "graph.instagram.com", "bat.bing.com",
            "mc.yandex.ru", "metrika.yandex.ru", "log-va.tiktokv.com", "mon-va.tiktokv.com",
            "analytics.twitter.com", "t.co", "snowplowanalytics.com", "heapanalytics.com",
            "wzrkt.com", "api.clevertap.com", "log.byteoversea.com"
        )

        val TELEMETRY_DOMAINS = setOf(
            "telemetry.microsoft.com", "vortex.data.microsoft.com", "vortex-win.data.microsoft.com",
            "settings-win.data.microsoft.com", "watson.telemetry.microsoft.com",
            "events.data.microsoft.com", "mobile.events.data.microsoft.com",
            "app-measurement.com", "firebaselogging-pa.googleapis.com",
            "crashlyticsreports-pa.googleapis.com", "firebase-settings.crashlytics.com",
            "logs.netflix.com", "ichnaea.netflix.com", "events.redditmedia.com",
            "metrics.icloud.com", "xp.apple.com", "samsungcloudsolution.com",
            "nmetrics.samsung.com", "tracking.miui.com", "data.mistat.xiaomi.com",
            "data.mistat.intl.xiaomi.com", "analytics.oneplus.net", "open.oneplus.net",
            "feedback.oneplus.com", "telemetry.mozilla.org", "incoming.telemetry.mozilla.org",
            "client-telemetry.uber.com", "log.spotify.com", "spclient.wg.spotify.com",
            "ads-fa.spotify.com", "analytics.s3.amazonaws.com", "fls-na.amazon.com",
            "device-metrics-us.amazon.com", "device-metrics-us-2.amazon.com",
            "mads.amazon-adsystem.com", "data.hicloud.com", "metrics.data.hicloud.com",
            "logbak.hicloud.com", "applog.snssdk.com", "i.snssdk.com",
            // ColorOS / HeyTap / OPPO telemetry beacons
            "log.heytapmobile.com", "telemetry.heytap.com", "ck.heytapmobile.com",
            "stat.heytapmobi.com", "dc.oppomobile.com", "dragate.heytapmobile.com",
            "dragate-in.heytapmobile.com"
        )
    }
}
