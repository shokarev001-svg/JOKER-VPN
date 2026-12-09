package com.v2ray.ang.joker.shield

/** Pure retry policy. Caller owns the VPN lifecycle and must preserve lockdown. */
object RecoveryPolicy {
    enum class Signal { VERIFIED, NETWORK_UNAVAILABLE, TRANSIENT_FAILURE, AUTH_FAILURE, CONFIG_INVALID, UNVERIFIED, USER_STOPPED }
    enum class Action { KEEP, WAIT_NETWORK, RETRY, STOP_AND_REPORT }
    data class Decision(val action: Action, val delayMs: Long = 0, val failures: Int = 0)

    fun decide(signal: Signal, failures: Int, jitterMs: Long = 0): Decision {
        require(failures in 0..5)
        require(jitterMs in 0..500)
        return when (signal) {
            Signal.VERIFIED -> Decision(Action.KEEP)
            Signal.NETWORK_UNAVAILABLE -> Decision(Action.WAIT_NETWORK, failures = failures)
            Signal.USER_STOPPED, Signal.AUTH_FAILURE, Signal.CONFIG_INVALID ->
                Decision(Action.STOP_AND_REPORT, failures = failures)
            Signal.TRANSIENT_FAILURE, Signal.UNVERIFIED -> {
                if (failures == 5) Decision(Action.STOP_AND_REPORT, failures = failures)
                else Decision(Action.RETRY, (1000L shl failures) + jitterMs, failures + 1)
            }
        }
    }
}
