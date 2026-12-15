package com.v2ray.ang.handler

import androidx.test.ext.junit.runners.AndroidJUnit4
import com.tencent.mmkv.MMKV
import com.v2ray.ang.AppConfig.PREF_BYPASS_APPS
import com.v2ray.ang.AppConfig.PREF_PER_APP_PROXY
import com.v2ray.ang.AppConfig.PREF_PER_APP_PROXY_SET
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.util.UUID

@RunWith(AndroidJUnit4::class)
class BetaRoutingPreferencesTest {
    @Test fun cleanInstallAndUpdatedChoices() {
        withStore { store ->
            val initial = BetaRoutingPreferences(store)
            initial.initialize { true }
            initial.applyBeforeTunnel(lockdownDisabled = false)
            assertFalse(store.decodeBool(PREF_PER_APP_PROXY, false))
            assertNull(store.decodeStringSet(PREF_PER_APP_PROXY_SET))
            initial.applyBeforeTunnel(lockdownDisabled = true)
            assertTrue(store.decodeBool(PREF_PER_APP_PROXY, false))
            assertTrue(store.decodeBool(PREF_BYPASS_APPS, false))
            assertEquals(setOf("ru.rostel", "ru.sberbankmobile", "com.avito.android"),
                store.decodeStringSet(PREF_PER_APP_PROXY_SET))
            assertTrue(store.encode(PREF_PER_APP_PROXY, false))
            assertTrue(store.encode(PREF_PER_APP_PROXY_SET, emptySet<String>()))
            val restarted = BetaRoutingPreferences(store)
            restarted.initialize { false }
            restarted.applyBeforeTunnel(lockdownDisabled = true)
            assertFalse(store.decodeBool(PREF_PER_APP_PROXY, true))
            assertEquals(emptySet<String>(), store.decodeStringSet(PREF_PER_APP_PROXY_SET))
        }
    }

    @Test fun legacyAndRestoredStoresKeepOriginalRouting() {
        withStore { store ->
            val routing = BetaRoutingPreferences(store)
            routing.initialize { false }
            routing.applyBeforeTunnel(lockdownDisabled = true)
            assertFalse(store.decodeBool(PREF_PER_APP_PROXY, false))
            assertNull(store.decodeStringSet(PREF_PER_APP_PROXY_SET))
            assertTrue(store.encode(PREF_PER_APP_PROXY_SET, setOf("test.user.choice")))
            routing.initialize { true }
            routing.applyBeforeTunnel(lockdownDisabled = true)
            assertEquals(setOf("test.user.choice"), store.decodeStringSet(PREF_PER_APP_PROXY_SET))
            assertFalse(store.decodeBool(PREF_BYPASS_APPS, false))
        }
    }

    @Test fun persistedChoicesSurviveStoreCloseAndReopen() {
        val id = "routing-persistence-" + UUID.randomUUID()
        fun openStore() = MMKV.mmkvWithID(id, MMKV.MULTI_PROCESS_MODE)
        try {
            val first = openStore()
            try {
                BetaRoutingPreferences(first).initialize { true }
                // A deferred preset must survive a storage reopen.
                BetaRoutingPreferences(first).applyBeforeTunnel(lockdownDisabled = false)
                assertFalse(first.decodeBool(PREF_PER_APP_PROXY, false))
                first.sync()
            } finally {
                first.close()
            }
            val second = openStore()
            try {
                val routing = BetaRoutingPreferences(second)
                routing.initialize { false }
                routing.applyBeforeTunnel(lockdownDisabled = true)
                assertTrue(second.decodeBool(PREF_PER_APP_PROXY, false))
                assertTrue(second.decodeBool(PREF_BYPASS_APPS, false))
                assertEquals(setOf("ru.rostel", "ru.sberbankmobile", "com.avito.android"),
                    second.decodeStringSet(PREF_PER_APP_PROXY_SET))
                assertTrue(second.encode(PREF_PER_APP_PROXY, false))
                assertTrue(second.encode(PREF_PER_APP_PROXY_SET, setOf("test.user.choice")))
                second.sync()
            } finally {
                second.close()
            }
            val third = openStore()
            try {
                val routing = BetaRoutingPreferences(third)
                routing.initialize { false }
                routing.applyBeforeTunnel(lockdownDisabled = true)
                assertTrue(third.containsKey(PREF_PER_APP_PROXY))
                assertFalse(third.decodeBool(PREF_PER_APP_PROXY, true))
                assertTrue(third.decodeBool(PREF_BYPASS_APPS, false))
                assertEquals(setOf("test.user.choice"),
                    third.decodeStringSet(PREF_PER_APP_PROXY_SET))
            } finally {
                third.close()
            }
        } finally {
            MMKV.removeStorage(id)
        }
    }

    private fun withStore(test: (MMKV) -> Unit) {
        val id = "routing-test-" + UUID.randomUUID()
        val store = MMKV.mmkvWithID(id, MMKV.MULTI_PROCESS_MODE)
        try {
            test(store)
        } finally {
            store.close()
            MMKV.removeStorage(id)
        }
    }
}
