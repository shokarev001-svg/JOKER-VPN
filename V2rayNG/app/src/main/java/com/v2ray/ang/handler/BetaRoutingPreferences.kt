package com.v2ray.ang.handler

import com.tencent.mmkv.MMKV
import com.v2ray.ang.AppConfig.PREF_BYPASS_APPS
import com.v2ray.ang.AppConfig.PREF_PER_APP_PROXY
import com.v2ray.ang.AppConfig.PREF_PER_APP_PROXY_SET
import com.v2ray.ang.joker.shield.BetaDirectAppDefaults
import com.v2ray.ang.joker.shield.BetaDirectAppInitializer

internal class BetaRoutingPreferences(private val storage: MMKV) {
    private val eligible = "joker_five_user_routing_eligible_v2"

    fun initialize(isFreshInstall: () -> Boolean) = withLock {
        if (storage.count() == 0L && isFreshInstall()) storage.encode(eligible, true)
        Unit
    }

    fun applyBeforeTunnel(lockdownDisabled: Boolean) = withLock {
        BetaDirectAppInitializer.initialize(object : BetaDirectAppInitializer.Store {
            override fun snapshot() = BetaDirectAppDefaults.Snapshot(
                freshInstallVerified = storage.decodeBool(eligible, false),
                initialized = false, // Any stored routing key already suppresses initialization.
                enabledPresent = storage.containsKey(PREF_PER_APP_PROXY),
                bypassPresent = storage.containsKey(PREF_BYPASS_APPS),
                selectionPresent = storage.containsKey(PREF_PER_APP_PROXY_SET),
                lockdownActiveOrUnknown = !lockdownDisabled
            )

            override fun writeSelection(value: Set<String>) = storage.encode(PREF_PER_APP_PROXY_SET, value)
            override fun writeBypass(value: Boolean) = storage.encode(PREF_BYPASS_APPS, value)
            override fun writeEnabled(value: Boolean) = storage.encode(PREF_PER_APP_PROXY, value)
        })
    }

    private fun <T> withLock(block: () -> T): T = synchronized(storage) {
        storage.lock()
        try {
            block()
        } finally {
            storage.unlock()
        }
    }
}
