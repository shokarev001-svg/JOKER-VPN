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

    /**
     * Experimental decision bridge, not a runtime switch. Caller must bind
     * authorized nodes, local measurements and monitor identities to this
     * session, network and configuration. No external I/O or routing.
     */
    internal fun decideWithDiagnosis(
        input: Input,
        diagnostic: AdaptiveEvidence.Input,
        configurationGeneration: Long,
        localTimeoutsConfirmed: Boolean = false
    ): Decision {
        val base = decide(input)
        fun hold(action: Action) = Decision(action, failures = input.failures)
        when (base.action) {
            Action.STOPPED, Action.REQUIRE_LOCKDOWN, Action.HOLD_UNSAFE, Action.WAIT_NETWORK -> return base
            else -> Unit
        }
        if (configurationGeneration <= 0 ||
            diagnostic.configuration != configurationGeneration ||
            diagnostic.node != input.currentId ||
            diagnostic.nowMs != input.safety.nowMs ||
            diagnostic.wantsVpn != input.safety.userWantsVpn ||
            diagnostic.networkAvailable != input.safety.networkAvailable)
            return hold(Action.RECHECK)
        return when (AdaptiveEvidence.classify(diagnostic).state) {
            AdaptiveEvidence.State.AUTH_FAILURE -> hold(Action.HOLD_UNSAFE)
            AdaptiveEvidence.State.HEALTHY_LOCAL ->
                if (base.action == Action.PROTECTED) base else hold(Action.RECHECK)
            AdaptiveEvidence.State.PATH_DISAGREEMENT,
            AdaptiveEvidence.State.INSUFFICIENT_EVIDENCE -> {
                // A local failure need not be a global outage. Permit only the first
                // candidate test, with current evidence and the normal signed gate.
                val last = diagnostic.localObservedAtMs ?: return hold(Action.RECHECK)
                val safety = input.safety
                val current = input.nodes.singleOrNull { it.id == input.currentId }
                    ?: return hold(Action.RECHECK)
                if (diagnostic.local != AdaptiveEvidence.Health.UNREACHABLE ||
                    safety.tunnel != TrafficSafetyPolicy.Evidence.UNKNOWN ||
                    current.health != NodeSelectionPolicy.Health.FAILED ||
                    current.observedAtMs != last || input.failures != 0 ||
                    base.action != Action.VERIFY_CANDIDATE ||
                    base.nodeId == null || base.nodeId == input.currentId ||
                    safety.sessionGeneration != safety.evidenceGeneration ||
                    safety.networkGeneration != safety.evidenceNetworkGeneration ||
                    safety.observedAtMs !in 0L..safety.nowMs ||
                    safety.nowMs - safety.observedAtMs > 30_000L ||
                    input.evidenceNodeId != current.id || safety.observedAtMs != last ||
                    !localTimeoutsConfirmed
                ) hold(Action.RECHECK) else base
            }
            AdaptiveEvidence.State.CORROBORATED_UNREACHABLE -> when (base.action) {
                Action.VERIFY_CANDIDATE ->
                    if (base.nodeId != null && base.nodeId != input.currentId) base else hold(Action.RECHECK)
                Action.WAIT_NODE, Action.RETRIES_EXHAUSTED -> base
                else -> hold(Action.RECHECK)
            }
            else -> hold(Action.RECHECK)
        }
    }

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
