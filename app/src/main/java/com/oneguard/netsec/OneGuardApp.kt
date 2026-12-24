package com.oneguard.netsec

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import com.oneguard.netsec.data.BlocklistEngine
import com.oneguard.netsec.data.GuardPreferences
import com.oneguard.netsec.data.TrafficLogStore

class OneGuardApp : Application() {

    lateinit var prefs: GuardPreferences
        private set

    lateinit var blocklistEngine: BlocklistEngine
        private set

    lateinit var trafficLogStore: TrafficLogStore
        private set

    override fun onCreate() {
        super.onCreate()
        prefs = GuardPreferences(this)
        blocklistEngine = BlocklistEngine(this)
        trafficLogStore = TrafficLogStore(maxEntries = 500)
        syncBlocklistFromPrefs()
        createNotificationChannels()
    }

    fun syncBlocklistFromPrefs() {
        blocklistEngine.syncConfig(
            customAllow = prefs.customAllowDomains,
            customBlock = prefs.customBlockDomains,
            enabledCategories = prefs.blockCategories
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
            NotificationManager.IMPORTANCE_DEFAULT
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
