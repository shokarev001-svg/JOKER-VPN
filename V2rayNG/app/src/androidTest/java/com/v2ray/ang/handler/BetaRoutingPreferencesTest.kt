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
            assertTrue(initial.readBool(PREF_PER_APP_PROXY, false))
            assertTrue(initial.readBool(PREF_BYPASS_APPS, false))
            assertEquals(setOf("ru.rostel", "ru.sberbankmobile", "com.avito.android"),
                initial.readSet(PREF_PER_APP_PROXY_SET))
            assertTrue(store.encode(PREF_PER_APP_PROXY, false))
            assertTrue(store.encode(PREF_PER_APP_PROXY_SET, emptySet<String>()))
            val restarted = BetaRoutingPreferences(store)
            restarted.initialize { false }
            assertFalse(restarted.readBool(PREF_PER_APP_PROXY, true))
            assertEquals(emptySet<String>(), restarted.readSet(PREF_PER_APP_PROXY_SET))
        }
    }

    @Test fun legacyAndRestoredStoresKeepOriginalRouting() {
        withStore { store ->
            val routing = BetaRoutingPreferences(store)
            routing.initialize { false }
            assertFalse(routing.readBool(PREF_PER_APP_PROXY, false))
            assertNull(routing.readSet(PREF_PER_APP_PROXY_SET))
            assertTrue(store.encode(PREF_PER_APP_PROXY_SET, setOf("test.user.choice")))
            routing.initialize { true }
            assertEquals(setOf("test.user.choice"), routing.readSet(PREF_PER_APP_PROXY_SET))
            assertFalse(routing.readBool(PREF_BYPASS_APPS, false))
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
