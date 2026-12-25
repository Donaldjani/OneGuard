package com.oneguard.netsec

import com.oneguard.netsec.data.PostureCheckItem
import com.oneguard.netsec.data.RiskLevel
import com.oneguard.netsec.security.AppThreatScanner
import com.oneguard.netsec.security.DevicePostureAuditor
import com.oneguard.netsec.ui.GuardConfigUiState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.LocalDate

class SecuritySuiteTest {

    @Test
    fun appThreatScannerFlagsBankingTrojanCombo() {
        val result = AppThreatScanner.scoreAppHeuristics(
            permissions = setOf(
                "android.permission.INTERNET",
                "android.permission.SYSTEM_ALERT_WINDOW",
                "android.permission.READ_SMS"
            ),
            isSystem = false,
            isSideloaded = true,
            isDebugSigned = false
        )
        assertTrue(result.score >= 55)
        assertEquals(RiskLevel.CRITICAL, result.level)
        assertTrue(result.reasons.any { it.contains("banking-trojan", ignoreCase = true) })
    }

    @Test
    fun appThreatScannerFlagsDropperAndDebugCert() {
        val result = AppThreatScanner.scoreAppHeuristics(
            permissions = setOf(
                "android.permission.REQUEST_INSTALL_PACKAGES",
                "android.permission.QUERY_ALL_PACKAGES"
            ),
            isSystem = false,
            isSideloaded = true,
            isDebugSigned = true
        )
        assertTrue(result.score >= 55)
        assertEquals(RiskLevel.CRITICAL, result.level)
    }

    @Test
    fun appThreatScannerExcludesKnownSecuritySuitesAndCleanApps() {
        val suite = AppThreatScanner.scoreAppHeuristics(
            permissions = setOf(
                "android.permission.INTERNET",
                "android.permission.BIND_ACCESSIBILITY_SERVICE",
                "android.permission.QUERY_ALL_PACKAGES"
            ),
            isSystem = false,
            isSideloaded = false,
            isDebugSigned = false,
            isKnownSecuritySuite = true
        )
        assertEquals(0, suite.score)
        assertEquals(RiskLevel.SAFE, suite.level)

        val clean = AppThreatScanner.scoreAppHeuristics(
            permissions = setOf("android.permission.INTERNET"),
            isSystem = false,
            isSideloaded = false,
            isDebugSigned = false
        )
        assertEquals(0, clean.score)
        assertEquals(RiskLevel.SAFE, clean.level)
    }

    @Test
    fun devicePostureComputesPatchAgeAndScore() {
        val today = LocalDate.of(2026, 12, 25)
        assertEquals(20, DevicePostureAuditor.patchAgeDays("2026-12-05", today))
        assertEquals(null, DevicePostureAuditor.patchAgeDays("not-a-date", today))

        val (score, grade) = DevicePostureAuditor.scoreFromChecks(
            listOf(
                PostureCheckItem("a", "Lock", "MISSING", "", RiskLevel.CRITICAL),
                PostureCheckItem("b", "ADB", "ON", "", RiskLevel.WARNING),
                PostureCheckItem("c", "Root", "CLEAN", "", RiskLevel.SAFE)
            )
        )
        assertEquals(68, score)
        assertEquals("C", grade)
    }

    @Test
    fun devicePostureDetectsMajorSecuritySuites() {
        val found = DevicePostureAuditor.detectKnownSecuritySuites(
            listOf(
                "com.antivirus" to "AVG AntiVirus",
                "com.bitdefender.security" to "Bitdefender Mobile Security",
                "com.kms.free" to "Kaspersky",
                "com.wsandroid.suite" to "McAfee Security",
                "com.symantec.mobilesecurity" to "Norton 360",
                "com.example.random" to "Random App"
            )
        )
        assertEquals(5, found.size)
        assertEquals(
            setOf("AVG", "Bitdefender", "Kaspersky", "McAfee", "Norton"),
            found.map { it.brandName }.toSet()
        )
    }

    @Test
    fun securitySuiteDefaultsAreEnabled() {
        val cfg = GuardConfigUiState()
        assertTrue(cfg.realtimeAppScanEnabled)
        assertTrue(cfg.postureAlertsEnabled)
    }
}
