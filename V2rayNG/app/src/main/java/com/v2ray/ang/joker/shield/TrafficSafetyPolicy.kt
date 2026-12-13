package com.v2ray.ang.joker.shield

/**
 * Evaluates privacy evidence, not packet routing. All evidence must come from
 * the current VPN session and network generation. Android OS lockdown must
 * be enabled independently; this object cannot enforce a kill switch.
 */
object TrafficSafetyPolicy {
    enum class State { STOPPED, NEED_LOCKDOWN, BLOCKED_PENDING, BLOCKED_UNSAFE, VERIFIED }
    enum class Evidence { UNKNOWN, PASS, FAIL }
    data class Input(
        val userWantsVpn: Boolean,
        val osLockdownConfirmed: Boolean,
        val configurationValid: Boolean,
        val sessionGeneration: Long,
        val evidenceGeneration: Long,
        val networkAvailable: Boolean,
        val tunnel: Evidence,
        val dns: Evidence,
        val ipv4: Evidence,
        val ipv6: Evidence,
        val observedAtMs: Long,
        val nowMs: Long,
        // Independent network epoch; absent evidence must never report protection.
        val networkGeneration: Long = -1,
        val evidenceNetworkGeneration: Long = -1
    )
    data class Decision(val state: State, val mayReportProtected: Boolean = false)

    fun evaluate(input: Input): Decision {
        if (!input.userWantsVpn) return Decision(State.STOPPED)
        if (!input.osLockdownConfirmed) return Decision(State.NEED_LOCKDOWN)
        if (!input.configurationValid) return Decision(State.BLOCKED_UNSAFE)
        if (!input.networkAvailable) return Decision(State.BLOCKED_PENDING)
        if (input.sessionGeneration < 0 || input.evidenceGeneration != input.sessionGeneration ||
            input.networkGeneration < 0 || input.evidenceNetworkGeneration != input.networkGeneration ||
            input.observedAtMs < 0 || input.nowMs < input.observedAtMs ||
            input.nowMs - input.observedAtMs > 30_000L) return Decision(State.BLOCKED_PENDING)
        val evidence = listOf(input.tunnel, input.dns, input.ipv4, input.ipv6)
        if (Evidence.FAIL in evidence) return Decision(State.BLOCKED_UNSAFE)
        if (evidence.any { it != Evidence.PASS }) return Decision(State.BLOCKED_PENDING)
        return Decision(State.VERIFIED, true)
    }
}


/**
 * User-facing mode interpretation only. Does not change Android settings,
 * enforce routing, initiate recovery or relax TrafficSafetyPolicy.
 * SESSION_ONLY requires future runtime enforcement and device validation.
 */
object SessionProtectionPolicy {
    enum class Mode { SESSION_ONLY, STRICT }
    enum class State {
        DIRECT_ACCESS_EXPECTED, SYSTEM_MANAGED_STOP, SYSTEM_SETTINGS_UNKNOWN,
        STRICT_SETUP_REQUIRED, MODE_CONFLICT, SESSION_ACTIVE_UNVERIFIED,
        SESSION_RECOVERY_UNVERIFIED, SESSION_INTERFACE_LOST,
        STRICT_ACTIVE, STRICT_RECOVERY
    }
    data class Input(
        val mode: Mode,
        val userWantsVpn: Boolean,
        val alwaysOn: Boolean?,
        val lockdown: Boolean?,
        val interfaceRetained: Boolean,
        val recoveryNeeded: Boolean
    )
    data class Decision(val state: State, val mayReportProtected: Boolean = false)

    fun evaluate(input: Input): Decision {
        val alwaysOn = input.alwaysOn
        val lockdown = input.lockdown
        if (alwaysOn == null || lockdown == null || (!alwaysOn && lockdown))
            return Decision(State.SYSTEM_SETTINGS_UNKNOWN)
        if (!input.userWantsVpn) {
            if (alwaysOn || lockdown) return Decision(State.SYSTEM_MANAGED_STOP)
            return Decision(if (input.mode == Mode.STRICT) State.STRICT_SETUP_REQUIRED
                            else State.DIRECT_ACCESS_EXPECTED)
        }
        if (input.mode == Mode.STRICT) {
            if (!alwaysOn || !lockdown) return Decision(State.STRICT_SETUP_REQUIRED)
            return Decision(if (input.recoveryNeeded || !input.interfaceRetained)
                State.STRICT_RECOVERY else State.STRICT_ACTIVE)
        }
        if (alwaysOn || lockdown) return Decision(State.MODE_CONFLICT)
        if (!input.interfaceRetained) return Decision(State.SESSION_INTERFACE_LOST)
        return Decision(if (input.recoveryNeeded) State.SESSION_RECOVERY_UNVERIFIED
                        else State.SESSION_ACTIVE_UNVERIFIED)
    }
}
