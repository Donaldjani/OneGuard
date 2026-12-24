package com.oneguard.netsec.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import com.oneguard.netsec.data.ThemeMode

data class OneGuardPalette(
    val background: Color,
    val navBar: Color,
    val surface: Color,
    val surfaceElevated: Color,
    val border: Color,
    val borderBright: Color,
    val textPrimary: Color,
    val textSecondary: Color,
    val textMuted: Color,
    val safe: Color,
    val safeBg: Color,
    val info: Color,
    val infoBg: Color,
    val warning: Color,
    val warningBg: Color,
    val critical: Color,
    val criticalBg: Color
)

private val DarkPalette = OneGuardPalette(
    background = Color(0xFF070A0F),
    navBar = Color(0xFF0A0F18),
    surface = Color(0xFF0F1622),
    surfaceElevated = Color(0xFF151F30),
    border = Color(0xFF1F2E45),
    borderBright = Color(0xFF2B4160),
    textPrimary = Color(0xFFF1F5F9),
    textSecondary = Color(0xFF94A3B8),
    textMuted = Color(0xFF64748B),
    safe = Color(0xFF00E699),
    safeBg = Color(0xFF062920),
    info = Color(0xFF22D3EE),
    infoBg = Color(0xFF092530),
    warning = Color(0xFFF59E0B),
    warningBg = Color(0xFF2E1E06),
    critical = Color(0xFFFF4D6A),
    criticalBg = Color(0xFF310D16)
)

private val LightPalette = OneGuardPalette(
    background = Color(0xFFF3F6FA),
    navBar = Color(0xFFFFFFFF),
    surface = Color(0xFFFFFFFF),
    surfaceElevated = Color(0xFFE9EFF6),
    border = Color(0xFFD5DFEC),
    borderBright = Color(0xFFBAC9DC),
    textPrimary = Color(0xFF0F172A),
    textSecondary = Color(0xFF475569),
    textMuted = Color(0xFF64748B),
    safe = Color(0xFF059669),
    safeBg = Color(0xFFD1FAE5),
    info = Color(0xFF0284C7),
    infoBg = Color(0xFFE0F2FE),
    warning = Color(0xFFD97706),
    warningBg = Color(0xFFFEF3C7),
    critical = Color(0xFFE11D48),
    criticalBg = Color(0xFFFFE4E6)
)

/**
 * Dynamic color accessor so all existing screens automatically flip between AMOLED Dark and Frost Light.
 */
object GuardColors {
    private var active by mutableStateOf(DarkPalette)

    val Background: Color get() = active.background
    val NavBar: Color get() = active.navBar
    val Surface: Color get() = active.surface
    val SurfaceElevated: Color get() = active.surfaceElevated
    val Border: Color get() = active.border
    val BorderBright: Color get() = active.borderBright
    val TextPrimary: Color get() = active.textPrimary
    val TextSecondary: Color get() = active.textSecondary
    val TextMuted: Color get() = active.textMuted
    val Safe: Color get() = active.safe
    val SafeBg: Color get() = active.safeBg
    val Info: Color get() = active.info
    val InfoBg: Color get() = active.infoBg
    val Warning: Color get() = active.warning
    val WarningBg: Color get() = active.warningBg
    val Critical: Color get() = active.critical
    val CriticalBg: Color get() = active.criticalBg

    fun apply(mode: ThemeMode) {
        active = if (mode == ThemeMode.LIGHT) LightPalette else DarkPalette
    }
}

val LocalThemeMode = staticCompositionLocalOf { ThemeMode.DARK }

private val DarkScheme = darkColorScheme(
    primary = DarkPalette.safe,
    onPrimary = Color(0xFF002116),
    secondary = DarkPalette.info,
    onSecondary = Color(0xFF001F26),
    background = DarkPalette.background,
    onBackground = DarkPalette.textPrimary,
    surface = DarkPalette.surface,
    onSurface = DarkPalette.textPrimary,
    surfaceVariant = DarkPalette.surfaceElevated,
    onSurfaceVariant = DarkPalette.textSecondary,
    error = DarkPalette.critical,
    onError = Color.White,
    outline = DarkPalette.border
)

private val LightScheme = lightColorScheme(
    primary = LightPalette.safe,
    onPrimary = Color.White,
    secondary = LightPalette.info,
    onSecondary = Color.White,
    background = LightPalette.background,
    onBackground = LightPalette.textPrimary,
    surface = LightPalette.surface,
    onSurface = LightPalette.textPrimary,
    surfaceVariant = LightPalette.surfaceElevated,
    onSurfaceVariant = LightPalette.textSecondary,
    error = LightPalette.critical,
    onError = Color.White,
    outline = LightPalette.border
)

@Composable
fun OneGuardTheme(
    mode: ThemeMode = ThemeMode.DARK,
    content: @Composable () -> Unit
) {
    GuardColors.apply(mode)
    CompositionLocalProvider(LocalThemeMode provides mode) {
        MaterialTheme(
            colorScheme = if (mode == ThemeMode.LIGHT) LightScheme else DarkScheme,
            content = content
        )
    }
}
