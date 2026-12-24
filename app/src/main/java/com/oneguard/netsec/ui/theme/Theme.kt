package com.oneguard.netsec.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

object GuardColors {
    val Background = Color(0xFF070A0F)
    val NavBar = Color(0xFF0A0F18)
    val Surface = Color(0xFF0F1622)
    val SurfaceElevated = Color(0xFF151F30)
    val Border = Color(0xFF1F2E45)
    val BorderBright = Color(0xFF2B4160)

    val TextPrimary = Color(0xFFF1F5F9)
    val TextSecondary = Color(0xFF94A3B8)
    val TextMuted = Color(0xFF64748B)

    val Safe = Color(0xFF00E699)
    val SafeBg = Color(0xFF062920)
    val Info = Color(0xFF22D3EE)
    val InfoBg = Color(0xFF092530)
    val Warning = Color(0xFFF59E0B)
    val WarningBg = Color(0xFF2E1E06)
    val Critical = Color(0xFFFF4D6A)
    val CriticalBg = Color(0xFF310D16)
}

private val OneGuardDarkScheme = darkColorScheme(
    primary = GuardColors.Safe,
    onPrimary = Color(0xFF002116),
    secondary = GuardColors.Info,
    onSecondary = Color(0xFF001F26),
    background = GuardColors.Background,
    onBackground = GuardColors.TextPrimary,
    surface = GuardColors.Surface,
    onSurface = GuardColors.TextPrimary,
    surfaceVariant = GuardColors.SurfaceElevated,
    onSurfaceVariant = GuardColors.TextSecondary,
    error = GuardColors.Critical,
    onError = Color.White,
    outline = GuardColors.Border
)

@Composable
fun OneGuardTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = OneGuardDarkScheme,
        content = content
    )
}
