package com.v2ray.ang.handler

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.security.MessageDigest

@RunWith(AndroidJUnit4::class)
class SubscriberInPlaceUpgradeTest {
    @Test fun membershipSurvivesActualPackageReplacement() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val context = instrumentation.targetContext
        // Never allow the probe to access production or subscriber installations.
        assertEquals("com.joker.vpn.upgradelab", context.packageName)
        val stage = InstrumentationRegistry.getArguments().getString("upgradeStage")
        val prefs = context.getSharedPreferences("disposable-upgrade-probe", 0)
        val token = MmkvManager.getOrCreateMembershipToken()
        assertTrue(Regex("[0-9a-f]{64}").matches(token))
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(token.toByteArray(Charsets.US_ASCII))
            .joinToString("") { "%02x".format(it.toInt() and 255) }
        when (stage) {
            "seed" -> {
                assertFalse(prefs.contains("digest"))
                assertTrue(prefs.edit().putString("digest", digest).commit())
            }
            "verify" -> {
                assertTrue(prefs.contains("digest"))
                // Use a boolean assertion to avoid revealing credentials or hashes in logs.
                assertTrue(prefs.getString("digest", null) == digest)
            }
            else -> fail("Unknown disposable upgrade stage")
        }
    }
}
