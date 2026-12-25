package com.oneguard.netsec

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import com.oneguard.netsec.data.BlocklistEngine
import com.oneguard.netsec.data.GuardPreferences
import com.oneguard.netsec.data.ScanHistoryStore
import com.oneguard.netsec.data.TrafficLogStore
import com.oneguard.netsec.security.AlertNotifier
import com.oneguard.netsec.security.IdsEngine
import com.oneguard.netsec.security.LinkHealthWatchdog

class OneGuardApp : Application() {

    lateinit var prefs: GuardPreferences
        private set

    lateinit var blocklistEngine: BlocklistEngine
        private set

    lateinit var trafficLogStore: TrafficLogStore
        private set

    lateinit var scanHistoryStore: ScanHistoryStore
        private set

    lateinit var alertNotifier: AlertNotifier
        private set

    lateinit var idsEngine: IdsEngine
        private set

    lateinit var linkWatchdog: LinkHealthWatchdog
        private set

    lateinit var adaptiveEngine: com.oneguard.netsec.security.AdaptiveThreatEngine
        private set

    override fun onCreate() {
        super.onCreate()
        com.oneguard.netsec.util.CrashReporter.install(this)
        prefs = GuardPreferences(this)
        blocklistEngine = BlocklistEngine(this)
        trafficLogStore = TrafficLogStore(
            maxEntries = 500,
            initialCumulativeQueries = prefs.cumulativeQueries,
            initialCumulativeBlocked = prefs.cumulativeBlocked,
            onPersistTotals = { q, b ->
                prefs.cumulativeQueries = q
                prefs.cumulativeBlocked = b
            }
        )
        scanHistoryStore = ScanHistoryStore(prefs)
        alertNotifier = AlertNotifier(this, prefs)
        idsEngine = IdsEngine()
        adaptiveEngine = com.oneguard.netsec.security.AdaptiveThreatEngine(prefs.adaptiveModelJson)
        linkWatchdog = LinkHealthWatchdog(this).also {
            try { it.start() } catch (_: Throwable) {}
        }
        syncBlocklistFromPrefs()
        createNotificationChannels()
    }

    fun syncBlocklistFromPrefs() {
        blocklistEngine.syncConfig(
            customAllow = prefs.customAllowDomains,
            customBlock = prefs.customBlockDomains,
            enabledCategories = prefs.blockCategories,
            aggressiveAdBlock = prefs.aggressiveAdBlock
        )
    }

    private fun createNotificationChannels() {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        val vpnChannel = NotificationChannel(
            CHANNEL_VPN,
            getString(R.string.vpn_channel_name),
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = getString(R.string.vpn_channel_desc)
            setShowBadge(false)
        }
        val alertChannel = NotificationChannel(
            CHANNEL_ALERTS,
            getString(R.string.alerts_channel_name),
            NotificationManager.IMPORTANCE_HIGH
        ).apply {
            description = getString(R.string.alerts_channel_desc)
        }
        nm.createNotificationChannel(vpnChannel)
        nm.createNotificationChannel(alertChannel)
    }

    companion object {
        const val CHANNEL_VPN = "oneguard_vpn_channel"
        const val CHANNEL_ALERTS = "oneguard_alerts_channel"
    }
}
