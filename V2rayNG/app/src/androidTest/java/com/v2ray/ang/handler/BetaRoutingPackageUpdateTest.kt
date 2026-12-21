package com.v2ray.ang.handler

import androidx.test.ext.junit.runners.AndroidJUnit4
import com.v2ray.ang.AppConfig.PREF_BYPASS_APPS
import com.v2ray.ang.AppConfig.PREF_PER_APP_PROXY
import com.v2ray.ang.AppConfig.PREF_PER_APP_PROXY_SET
import com.v2ray.ang.dto.entities.SubscriptionItem
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class BetaRoutingPackageUpdateTest {
    private val subscriptionId = "ci-package-update-subscription"
    private val membershipFingerprintKey = "CI_MEMBERSHIP_TOKEN_FINGERPRINT"

    private fun membershipFingerprint(): String {
        val token = MmkvManager.getOrCreateMembershipToken()
        return java.security.MessageDigest.getInstance("SHA-256")
            .digest(token.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it.toInt() and 255) }
    }

    @Test fun prepareUserChoiceBeforePackageUpdate() {
        // Exercise the real SETTING store initialized by the target Application.
        // This also proves that fresh-install eligibility survived app startup.
        MmkvManager.applyBetaRoutingBeforeTunnel(lockdownDisabled = true)
        assertTrue(MmkvManager.decodeSettingsBool(PREF_PER_APP_PROXY, false))
        assertTrue(MmkvManager.decodeSettingsBool(PREF_BYPASS_APPS, false))
        assertEquals(
            setOf("ru.rostel", "ru.sberbankmobile", "com.avito.android"),
            MmkvManager.decodeSettingsStringSet(PREF_PER_APP_PROXY_SET)
        )

        // Simulate an explicit UI choice before Android replaces the APK.
        assertTrue(MmkvManager.encodeSettings(PREF_PER_APP_PROXY, false))
        assertTrue(
            MmkvManager.encodeSettings(
                PREF_PER_APP_PROXY_SET,
                mutableSetOf("test.user.choice")
            )
        )

        // Persist actual membership and subscription stores used by production.
        // Only a one-way token fingerprint is duplicated into the test marker.
        assertTrue(
            MmkvManager.encodeSettings(
                membershipFingerprintKey,
                membershipFingerprint()
            )
        )
        MmkvManager.encodeSubscription(
            subscriptionId,
            SubscriptionItem(
                remarks = "CI preserved subscription",
                url = "https://invalid.example/subscription",
                lastUpdated = 4100026L,
            )
        )
        assertTrue(subscriptionId in MmkvManager.decodeSubsList())
    }

    @Test fun verifyUserChoiceAfterPackageUpdate() {
        // The package replacement starts a new target process. Reapplying the
        // preset must not overwrite keys persisted in the production store.
        MmkvManager.applyBetaRoutingBeforeTunnel(lockdownDisabled = true)
        assertFalse(MmkvManager.decodeSettingsBool(PREF_PER_APP_PROXY, true))
        assertTrue(MmkvManager.decodeSettingsBool(PREF_BYPASS_APPS, false))
        assertEquals(
            setOf("test.user.choice"),
            MmkvManager.decodeSettingsStringSet(PREF_PER_APP_PROXY_SET)
        )

        assertEquals(
            MmkvManager.decodeSettingsString(membershipFingerprintKey),
            membershipFingerprint()
        )
        assertTrue(subscriptionId in MmkvManager.decodeSubsList())
        val subscription = MmkvManager.decodeSubscription(subscriptionId)
        assertEquals("CI preserved subscription", subscription?.remarks)
        assertEquals("https://invalid.example/subscription", subscription?.url)
        assertEquals(4100026L, subscription?.lastUpdated)
    }
}
