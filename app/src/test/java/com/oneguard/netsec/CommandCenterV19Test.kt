package com.oneguard.netsec

import com.oneguard.netsec.data.AdaptiveSensitivity
import com.oneguard.netsec.data.OptimizerProfile
import com.oneguard.netsec.data.RiskLevel
import com.oneguard.netsec.data.ShredMode
import com.oneguard.netsec.security.AdaptiveThreatEngine
import com.oneguard.netsec.security.DeviceOptimizer
import com.oneguard.netsec.security.SecureFileShredder
import com.oneguard.netsec.ui.GuardConfigUiState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CommandCenterV19Test {

    @Test
    fun shredModeReturnsExpectedPassPatterns() {
        assertEquals(1, SecureFileShredder.passesForMode(ShredMode.QUICK_ZERO).size)
        assertEquals(0x00.toByte(), SecureFileShredder.passesForMode(ShredMode.QUICK_ZERO).first())

        val dod = SecureFileShredder.passesForMode(ShredMode.DOD_3PASS)
        assertEquals(3, dod.size)
        assertEquals(0x00.toByte(), dod[0])
        assertEquals(0xFF.toByte(), dod[1])
        assertEquals(null, dod[2]) // SecureRandom

        assertEquals(7, SecureFileShredder.passesForMode(ShredMode.DEEP_7PASS).size)
    }

    @Test
    fun deviceOptimizerComputesHealthScoreAccurately() {
        val healthy = DeviceOptimizer.computeHealthScore(
            ramAvailPct = 45,
            storageFreePct = 40,
            batteryTempC = 32f,
            lowMemory = false,
            powerSaveMode = false
        )
        assertEquals(100, healthy)

        val stressed = DeviceOptimizer.computeHealthScore(
            ramAvailPct = 8,
            storageFreePct = 5,
            batteryTempC = 44f,
            lowMemory = true,
            powerSaveMode = true
        )
        assertTrue(stressed <= 35)
    }

    @Test
    fun adaptiveThreatEngineLearnsAndPersistsFeedback() {
        val engine = AdaptiveThreatEngine()
        val before = engine.evaluateDomain("promo-customtoken.xyz", AdaptiveSensitivity.BALANCED)

        repeat(3) { engine.trainSample("promo-customtoken.xyz", isThreat = true) }
        val afterThreat = engine.evaluateDomain("promo-customtoken.xyz", AdaptiveSensitivity.BALANCED)
        assertTrue(afterThreat.score > before.score)
        assertTrue(afterThreat.matchedTokens.contains("customtoken"))

        // Export and reload into a fresh engine instance
        val json = engine.exportJson()
        val reloaded = AdaptiveThreatEngine(json)
        val reloadedEval = reloaded.evaluateDomain("promo-customtoken.xyz", AdaptiveSensitivity.BALANCED)
        assertEquals(afterThreat.score, reloadedEval.score)
        assertEquals(3, reloaded.getStats().threatSamples)

        // Safe feedback lowers score
        repeat(5) { reloaded.trainSample("promo-customtoken.xyz", isThreat = false) }
        val afterSafe = reloaded.evaluateDomain("promo-customtoken.xyz", AdaptiveSensitivity.BALANCED)
        assertTrue(afterSafe.score < afterThreat.score)

        // Reset restores clean baseline
        reloaded.reset()
        assertEquals(0, reloaded.getStats().threatSamples)
        assertEquals(0, reloaded.getStats().safeSamples)
    }

    @Test
    fun adaptiveThreatEngineDetectsPunycodeAndVelocityAnomalies() {
        val engine = AdaptiveThreatEngine()
        val puny = engine.evaluateDomain("xn--pple-43d.xyz", AdaptiveSensitivity.STRICT)
        assertEquals(RiskLevel.CRITICAL, puny.level)
        assertTrue(puny.score >= 60)

        engine.batchTrain(emptyList(), emptyList(), hourlyQueryCount = 20)
        engine.batchTrain(emptyList(), emptyList(), hourlyQueryCount = 22)
        engine.batchTrain(emptyList(), emptyList(), hourlyQueryCount = 18)
        assertTrue(engine.isVelocityAnomalous(100, AdaptiveSensitivity.BALANCED))
        assertFalse(engine.isVelocityAnomalous(25, AdaptiveSensitivity.BALANCED))
    }

    @Test
    fun v19ConfigDefaultsMatchExpectations() {
        val cfg = GuardConfigUiState()
        assertEquals(ShredMode.DOD_3PASS, cfg.shredMode)
        assertEquals(OptimizerProfile.BALANCED, cfg.optimizerProfile)
        assertEquals(AdaptiveSensitivity.BALANCED, cfg.adaptiveSensitivity)
        assertTrue(cfg.autoTrainEnabled)
    }
}
