package com.v2ray.ang.handler

import androidx.test.ext.junit.runners.AndroidJUnit4
import com.tencent.mmkv.MMKV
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
        MMKV.removeStorage(STORE_ID)
        val store = openStore()
        try {
            val routing = BetaRoutingPreferences(store)
            routing.initialize { true }
            routing.applyBeforeTunnel(lockdownDisabled = true)
            assertTrue(store.decodeBool(PREF_PER_APP_PROXY, false))
            assertTrue(store.decodeBool(PREF_BYPASS_APPS, false))
            assertEquals(
                setOf("ru.rostel", "ru.sberbankmobile", "com.avito.android"),
                store.decodeStringSet(PREF_PER_APP_PROXY_SET)
            )

            // Simulate an explicit user override before Android replaces the APK.
            assertTrue(store.encode(PREF_PER_APP_PROXY, false))
            assertTrue(store.encode(PREF_PER_APP_PROXY_SET, setOf("test.user.choice")))
            store.sync()
        } finally {
            store.close()
        }
    }

    @Test fun verifyUserChoiceAfterPackageUpdate() {
        val store = openStore()
        try {
            val routing = BetaRoutingPreferences(store)
            routing.initialize { false }
            routing.applyBeforeTunnel(lockdownDisabled = true)

            assertTrue(store.containsKey(PREF_PER_APP_PROXY))
            assertFalse(store.decodeBool(PREF_PER_APP_PROXY, true))
            assertTrue(store.decodeBool(PREF_BYPASS_APPS, false))
            assertEquals(
                setOf("test.user.choice"),
                store.decodeStringSet(PREF_PER_APP_PROXY_SET)
            )
        } finally {
            store.close()
            MMKV.removeStorage(STORE_ID)
        }
    }

    private fun openStore() = MMKV.mmkvWithID(STORE_ID, MMKV.MULTI_PROCESS_MODE)

    private companion object {
        const val STORE_ID = "beta-routing-package-update-v1"
    }
}
