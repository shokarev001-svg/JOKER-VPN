package com.v2ray.ang.core

/** Bounded, fixed-label diagnostics; never returns exception text. */
internal enum class NativeStartupFailure {
    GEO_ASSET, PORT_IN_USE, PERMISSION, MISSING_FILE, SECURITY,
    INVALID_CONFIG, INVALID_ARGUMENT, UNSUPPORTED, DNS, ROUTING, TRANSPORT,
    INBOUND, OUTBOUND, EMPTY_CONFIG, TUN, NETWORK_UNAVAILABLE, OTHER;

    companion object {
        fun classify(failure: Exception): NativeStartupFailure {
            if (failure is SecurityException) return SECURITY
            val message = failure.message?.take(8192).orEmpty().lowercase(java.util.Locale.ROOT)
            return when {
                "geoip" in message || "geosite" in message -> GEO_ASSET
                "address already in use" in message -> PORT_IN_USE
                "permission denied" in message -> PERMISSION
                "no such file" in message -> MISSING_FILE
                "empty config" in message || "config is empty" in message -> EMPTY_CONFIG
                "invalid argument" in message -> INVALID_ARGUMENT
                "unsupported" in message || "not supported" in message || "unknown protocol" in message -> UNSUPPORTED
                "invalid config" in message || "failed to parse" in message || "failed to build config" in message -> INVALID_CONFIG
                "network is unreachable" in message || "no route to host" in message -> NETWORK_UNAVAILABLE
                "tun" in message && ("device" in message || "descriptor" in message || "inbound" in message) -> TUN
                "dns" in message -> DNS
                "routing" in message || "router" in message -> ROUTING
                "transport" in message || "stream settings" in message -> TRANSPORT
                "inbound" in message -> INBOUND
                "outbound" in message -> OUTBOUND
                failure is IllegalArgumentException -> INVALID_ARGUMENT
                else -> OTHER
            }
        }
    }
}
