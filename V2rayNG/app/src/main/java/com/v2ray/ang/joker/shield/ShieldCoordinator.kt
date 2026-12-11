package com.v2ray.ang.joker.shield

/**
 * Pure coordinator for the three policies. Does not start or stop Android VPN
 * services or enforce routing. Caller serializes lifecycle events, binds all
 * evidence to the current session, maintains lockdown, and schedules retries.
 * A candidate is never an authorization to expose user traffic.
 */
object ShieldCoordinator {
    enum class Action { STOPPED, REQUIRE_LOCKDOWN, HOLD_UNSAFE, WAIT_NETWORK, WAIT_NODE, RECHECK, VERIFY_CANDIDATE, PROTECTED, RETRIES_EXHAUSTED }
    data class Input(
        val safety: TrafficSafetyPolicy.Input,
        val nodes: List<NodeSelectionPolicy.Node>,
        val currentId: String?,
        val failures: Int,
        val jitterMs: Long = 0,
        // Caller binds traffic evidence to the authenticated node in this session.
        val evidenceNodeId: String? = null
    )
    data class Decision(
        val action: Action,
        val nodeId: String? = null,
        val delayMs: Long = 0,
        val failures: Int = 0
    )

    fun decide(input: Input): Decision {
        require(input.failures in 0..5)
        require(input.jitterMs in 0..500)
        val safety = TrafficSafetyPolicy.evaluate(input.safety)
        fun hold(action: Action) = Decision(action, failures = input.failures)
        when (safety.state) {
            TrafficSafetyPolicy.State.STOPPED -> return hold(Action.STOPPED)
            TrafficSafetyPolicy.State.NEED_LOCKDOWN -> return hold(Action.REQUIRE_LOCKDOWN)
            TrafficSafetyPolicy.State.BLOCKED_UNSAFE -> return hold(Action.HOLD_UNSAFE)
            else -> Unit
        }
        if (input.nodes.any { it.id == input.currentId &&
                it.health == NodeSelectionPolicy.Health.AUTH_REJECTED })
            return hold(Action.HOLD_UNSAFE)
        if (!input.safety.networkAvailable) return hold(Action.WAIT_NETWORK)
        val selection = NodeSelectionPolicy.decide(
            input.nodes, input.currentId, input.safety.nowMs,
            input.safety.networkAvailable, input.safety.configurationValid,
            !input.safety.userWantsVpn
        )
        return when (selection.action) {
            NodeSelectionPolicy.Action.STOP -> hold(Action.HOLD_UNSAFE)
            NodeSelectionPolicy.Action.WAIT -> hold(Action.WAIT_NODE)
            NodeSelectionPolicy.Action.KEEP ->
                if (safety.mayReportProtected && selection.nodeId != null &&
                    input.evidenceNodeId == selection.nodeId) Decision(Action.PROTECTED, selection.nodeId)
                else hold(Action.RECHECK)
            NodeSelectionPolicy.Action.VERIFY_CANDIDATE -> {
                val retry = RecoveryPolicy.decide(
                    RecoveryPolicy.Signal.UNVERIFIED, input.failures, input.jitterMs
                )
                if (retry.action != RecoveryPolicy.Action.RETRY)
                    hold(Action.RETRIES_EXHAUSTED)
                else Decision(Action.VERIFY_CANDIDATE, selection.nodeId, retry.delayMs, retry.failures)
            }
        }
    }
}
