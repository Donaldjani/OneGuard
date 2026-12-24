package com.oneguard.netsec

import com.oneguard.netsec.data.BlockCategory
import com.oneguard.netsec.data.BlocklistEngine
import com.oneguard.netsec.data.RuleSource
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BlocklistEngineTest {

    @Test
    fun blocksExactAndSubdomainMatches() {
        val engine = BlocklistEngine(context = null)
        engine.syncConfig(emptySet(), emptySet(), BlockCategory.entries.toSet())

        val ad = engine.evaluate("sub.ads.doubleclick.net")
        assertTrue(ad.blocked)
        assertEquals(RuleSource.BUILTIN_ADS, ad.source)

        val malware = engine.evaluate("coinhive.com")
        assertTrue(malware.blocked)
        assertEquals(RuleSource.BUILTIN_MALWARE, malware.source)

        val tracker = engine.evaluate("api.mixpanel.com")
        assertTrue(tracker.blocked)
        assertEquals(RuleSource.BUILTIN_TRACKERS, tracker.source)

        val clean = engine.evaluate("oneplus.com")
        assertFalse(clean.blocked)
        assertEquals(RuleSource.ALLOWED, clean.source)
    }

    @Test
    fun customAllowlistOverridesBuiltInBlocklist() {
        val engine = BlocklistEngine(context = null)
        engine.syncConfig(
            customAllow = setOf("doubleclick.net"),
            customBlock = setOf("evil.local"),
            enabledCategories = BlockCategory.entries.toSet()
        )

        val allowed = engine.evaluate("ad.doubleclick.net")
        assertFalse(allowed.blocked)
        assertEquals(RuleSource.CUSTOM_ALLOW, allowed.source)

        val customBlocked = engine.evaluate("sub.evil.local")
        assertTrue(customBlocked.blocked)
        assertEquals(RuleSource.CUSTOM_BLOCK, customBlocked.source)
    }

    @Test
    fun categoryToggleDisablesBlocking() {
        val engine = BlocklistEngine(context = null)
        engine.syncConfig(emptySet(), emptySet(), setOf(BlockCategory.MALWARE))

        assertFalse(engine.evaluate("doubleclick.net").blocked)
        assertTrue(engine.evaluate("coinhive.com").blocked)
    }

    @Test
    fun aggressiveHeuristicBlocksRotatingAdSubdomainsButProtectsEssentials() {
        val engine = BlocklistEngine(context = null)
        engine.syncConfig(emptySet(), emptySet(), BlockCategory.entries.toSet(), aggressiveAdBlock = true)

        assertTrue(engine.evaluate("ads2.randomshoppingapp.in").blocked)
        assertTrue(engine.evaluate("telemetry.shadygame.net").blocked)
        assertFalse(engine.evaluate("paytm.com").blocked)
        assertFalse(engine.evaluate("analytics.googleapis.com").blocked)
    }

    @Test
    fun parsesHostsAndAdblockRuleFormats() {
        val engine = BlocklistEngine(context = null)
        assertEquals("ads.example.com", engine.parseHostsOrDomainLine("0.0.0.0 ads.example.com # comment"))
        assertEquals("track.foo.bar", engine.parseHostsOrDomainLine("||track.foo.bar^"))
        assertEquals("pixel.site.net", engine.parseHostsOrDomainLine("pixel.site.net"))
        assertEquals(null, engine.parseHostsOrDomainLine("0.0.0.0 localhost"))
    }
}
