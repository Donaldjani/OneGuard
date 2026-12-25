package com.oneguard.netsec.vpn

/**
 * Pure-Kotlin policy governing automatic Shield startup on app open and boot,
 * extracted so local JVM unit tests verify exact production behavior.
 */
object ShieldAutoStartPolicy {

    fun shouldAutoStartOnOpen(
        alreadyAttempted: Boolean,
        autoStartEnabled: Boolean,
        shieldRunning: Boolean
    ): Boolean {
        return !alreadyAttempted && autoStartEnabled && !shieldRunning
    }

    fun shouldAutoStartOnBoot(
        autoStartOnBootEnabled: Boolean,
        vpnAlreadyPrepared: Boolean
    ): Boolean {
        return autoStartOnBootEnabled && vpnAlreadyPrepared
    }
}
