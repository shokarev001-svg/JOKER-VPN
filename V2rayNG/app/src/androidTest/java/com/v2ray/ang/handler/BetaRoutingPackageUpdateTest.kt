package com.v2ray.ang.handler

import androidx.test.ext.junit.runners.AndroidJUnit4
import com.v2ray.ang.AppConfig.PREF_BYPASS_APPS
import com.v2ray.ang.AppConfig.PREF_PER_APP_PROXY
import com.v2ray.ang.AppConfig.PREF_PER_APP_PROXY_SET
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.dto.entities.SubscriptionItem
import com.v2ray.ang.enums.EConfigType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class BetaRoutingPackageUpdateTest {
    private val subscriptionId = "ci-package-update-subscription"
    private val profileGuid = "ci-package-update-profile"
    private val membershipFingerprintKey = "CI_MEMBERSHIP_TOKEN_FINGERPRINT"

    private fun membershipFingerprint(): String {
        val token = MmkvManager.getOrCreateMembershipToken()
        return java.security.MessageDigest.getInstance("SHA-256")
            .digest(token.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it.toInt() and 255) }
    }

    @Test fun prepareUserChoiceBeforePackageUpdate() {
        // Exercise the real SETTING store initialized by the target Application.
        // The service supplies false for enabled or unknown Android lockdown.
        MmkvManager.applyBetaRoutingBeforeTunnel(lockdownDisabled = false)
        assertFalse(MmkvManager.decodeSettingsBool(PREF_PER_APP_PROXY, false))
        assertFalse(MmkvManager.decodeSettingsBool(PREF_BYPASS_APPS, false))
        assertNull(MmkvManager.decodeSettingsStringSet(PREF_PER_APP_PROXY_SET))

        // The pending preset still applies when the service confirms lockdown is off.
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

        val storedProfileGuid = MmkvManager.encodeServerConfig(
            profileGuid,
            ProfileItem.create(EConfigType.VLESS).copy(
                subscriptionId = subscriptionId,
                remarks = "CI preserved profile",
                server = "192.0.2.1",
                serverPort = "443",
                password = "ci-not-a-secret",
                network = "tcp",
                security = "tls",
            )
        )
        assertEquals(profileGuid, storedProfileGuid)
        MmkvManager.setSelectServer(profileGuid)
        assertTrue(profileGuid in MmkvManager.decodeServerList(subscriptionId))
        assertEquals(profileGuid, MmkvManager.getSelectServer())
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

        val profile = MmkvManager.decodeServerConfig(profileGuid)
        assertEquals(EConfigType.VLESS, profile?.configType)
        assertEquals(subscriptionId, profile?.subscriptionId)
        assertEquals("CI preserved profile", profile?.remarks)
        assertEquals("192.0.2.1", profile?.server)
        assertEquals("443", profile?.serverPort)
        assertEquals("ci-not-a-secret", profile?.password)
        assertEquals("tcp", profile?.network)
        assertEquals("tls", profile?.security)
        assertTrue(profileGuid in MmkvManager.decodeServerList(subscriptionId))
        assertEquals(profileGuid, MmkvManager.getSelectServer())
    }
}
