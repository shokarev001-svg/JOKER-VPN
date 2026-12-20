package com.v2ray.ang.handler

import androidx.test.ext.junit.runners.AndroidJUnit4
import com.v2ray.ang.AppConfig.PREF_BYPASS_APPS
import com.v2ray.ang.AppConfig.PREF_PER_APP_PROXY
import com.v2ray.ang.AppConfig.PREF_PER_APP_PROXY_SET
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class BetaRoutingPackageUpdateTest {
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
    }
}
