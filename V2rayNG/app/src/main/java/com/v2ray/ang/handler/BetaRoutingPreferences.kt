package com.v2ray.ang.handler

import com.tencent.mmkv.MMKV
import com.v2ray.ang.AppConfig.PREF_BYPASS_APPS
import com.v2ray.ang.AppConfig.PREF_PER_APP_PROXY
import com.v2ray.ang.AppConfig.PREF_PER_APP_PROXY_SET
import com.v2ray.ang.joker.shield.BetaRoutingDefaults

internal class BetaRoutingPreferences(private val storage: MMKV) {
    private val marker = "joker_five_user_routing_defaults_v1"

    fun initialize(isFreshInstall: () -> Boolean) {
        synchronized(storage) {
            storage.lock()
            try {
                if (storage.count() == 0L && isFreshInstall()) storage.encode(marker, true)
            } finally {
                storage.unlock()
            }
        }
    }

    fun readBool(key: String, defaultValue: Boolean): Boolean {
        val routingSwitch = key == PREF_PER_APP_PROXY || key == PREF_BYPASS_APPS
        val preset = routingSwitch && storage.decodeBool(marker, false)
        return storage.decodeBool(key, defaultValue || preset)
    }

    fun readSet(key: String): MutableSet<String>? {
        val stored = storage.decodeStringSet(key)
        if (stored != null || key != PREF_PER_APP_PROXY_SET) return stored
        if (storage.containsKey(key)) return mutableSetOf()
        return if (storage.decodeBool(marker, false)) BetaRoutingDefaults.packages.toMutableSet() else null
    }
}
