package com.oneguard.netsec.vpn

import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import com.oneguard.netsec.MainActivity
import com.oneguard.netsec.OneGuardApp

/**
 * Quick Settings Tile so ColorOS users can toggle OneGuard Shield from the notification shade.
 */
class GuardTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        refreshTile()
    }

    override fun onClick() {
        super.onClick()
        val status = GuardVpnService.status.value
        if (status.running) {
            GuardVpnService.stop(this)
            refreshTile(forceActive = false)
            return
        }

        try {
            val prepareIntent = VpnService.prepare(this)
            if (prepareIntent != null) {
                // VPN permission hasn't been granted yet — open app cleanly
                val launch = Intent(this, MainActivity::class.java).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    val pi = android.app.PendingIntent.getActivity(
                        this,
                        42,
                        launch,
                        android.app.PendingIntent.FLAG_UPDATE_CURRENT or android.app.PendingIntent.FLAG_IMMUTABLE
                    )
                    startActivityAndCollapse(pi)
                } else {
                    @Suppress("DEPRECATION")
                    startActivityAndCollapse(launch)
                }
                return
            }

            GuardVpnService.start(this)
            refreshTile(forceActive = true)
        } catch (_: Throwable) {
            refreshTile(forceActive = false)
        }
    }

    private fun refreshTile(forceActive: Boolean? = null) {
        val tile = qsTile ?: return
        val app = application as? OneGuardApp
        val active = forceActive ?: GuardVpnService.status.value.running
        val modeLabel = app?.prefs?.vpnMode?.label ?: "DNS Shield"

        tile.state = if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = "OneGuard"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = if (active) modeLabel else "Paused"
        }
        tile.updateTile()
    }
}
