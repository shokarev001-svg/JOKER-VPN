package com.v2ray.ang.joker.shield

/**
 * Observe-only classification of native profile capabilities.
 * Never interprets a profile as a working connection, never logs credentials.
 * A managed deployment must independently verify its engine and server.
 */
object TransportReadiness {
    enum class Family { VLESS, HYSTERIA2, WIREGUARD, OTHER }
    enum class Security { TLS, REALITY, WIREGUARD, UNKNOWN }
    enum class State { CHECK_REQUIRED, INSECURE_SETTING, INCOMPLETE, NOT_EVALUATED }
    data class Result(val family: Family, val security: Security, val state: State)

    fun assess(type: String, security: String?, insecure: Boolean?,
               hasEndpoint: Boolean, hasCredential: Boolean, hasPeerKey: Boolean): Result {
        val family = when (type) {
            "VLESS" -> Family.VLESS
            "HYSTERIA2" -> Family.HYSTERIA2
            "WIREGUARD" -> Family.WIREGUARD
            else -> Family.OTHER
        }
        val mode = when {
            family == Family.WIREGUARD -> Security.WIREGUARD
            security == "tls" -> Security.TLS
            security == "reality" -> Security.REALITY
            else -> Security.UNKNOWN
        }
        val state = when {
            family == Family.OTHER -> State.NOT_EVALUATED
            insecure == true -> State.INSECURE_SETTING
            !hasEndpoint || !hasCredential -> State.INCOMPLETE
            mode == Security.UNKNOWN -> State.INCOMPLETE
            family == Family.HYSTERIA2 && mode != Security.TLS -> State.INCOMPLETE
            (mode == Security.REALITY || mode == Security.WIREGUARD) && !hasPeerKey -> State.INCOMPLETE
            else -> State.CHECK_REQUIRED
        }
        return Result(family, mode, state)
    }
}
