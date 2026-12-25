package com.oneguard.netsec

import com.oneguard.netsec.ui.GuardConfigUiState
import com.oneguard.netsec.vpn.ShieldAutoStartPolicy
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ShieldAutoStartTest {

    @Test
    fun configDefaultsEnableAutoStartAndDualLink() {
        val cfg = GuardConfigUiState()
        assertTrue(cfg.autoStartOnAppOpen)
        assertTrue(cfg.autoStartOnBoot)
        assertTrue(cfg.dualLinkDownloadEnabled)
        assertTrue(cfg.hedgedDohEnabled)
        assertTrue(cfg.dotFallbackEnabled)
        assertTrue(cfg.selectedResolvers.isNotEmpty())
        assertTrue(cfg.bypassedPackages.isEmpty())
    }

    @Test
    fun autoStartOnOpenRunsOnlyOnceWhenEnabledAndStopped() {
        assertTrue(
            ShieldAutoStartPolicy.shouldAutoStartOnOpen(
                alreadyAttempted = false,
                autoStartEnabled = true,
                shieldRunning = false
            )
        )
        // Respects manual Stop Shield / rotation
        assertFalse(
            ShieldAutoStartPolicy.shouldAutoStartOnOpen(
                alreadyAttempted = true,
                autoStartEnabled = true,
                shieldRunning = false
            )
        )
        // Respects user disabling auto-start
        assertFalse(
            ShieldAutoStartPolicy.shouldAutoStartOnOpen(
                alreadyAttempted = false,
                autoStartEnabled = false,
                shieldRunning = false
            )
        )
        // No-op when already running
        assertFalse(
            ShieldAutoStartPolicy.shouldAutoStartOnOpen(
                alreadyAttempted = false,
                autoStartEnabled = true,
                shieldRunning = true
            )
        )
    }

    @Test
    fun autoStartOnBootRequiresBothSettingAndVpnConsent() {
        assertTrue(ShieldAutoStartPolicy.shouldAutoStartOnBoot(autoStartOnBootEnabled = true, vpnAlreadyPrepared = true))
        assertFalse(ShieldAutoStartPolicy.shouldAutoStartOnBoot(autoStartOnBootEnabled = true, vpnAlreadyPrepared = false))
        assertFalse(ShieldAutoStartPolicy.shouldAutoStartOnBoot(autoStartOnBootEnabled = false, vpnAlreadyPrepared = true))
    }
}
