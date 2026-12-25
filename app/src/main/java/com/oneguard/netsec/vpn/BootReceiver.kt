package com.oneguard.netsec.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import com.oneguard.netsec.OneGuardApp

/**
 * Restores OneGuard local VPN protection automatically after ColorOS reboot or app update
 * when the user enabled Auto-Start on Boot and previously granted VPN consent.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED && action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        val app = context.applicationContext as? OneGuardApp ?: return
        if (!ShieldAutoStartPolicy.shouldAutoStartOnBoot(app.prefs.autoStartOnBoot, VpnService.prepare(context) == null)) {
            return
        }
        try {
            GuardVpnService.start(context)
        } catch (_: Exception) {
            // Background start restricted on some ColorOS configs; user can enable Always-on VPN in Settings
        }
    }
}
