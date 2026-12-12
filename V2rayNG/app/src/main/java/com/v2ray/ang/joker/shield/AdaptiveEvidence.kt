package com.v2ray.ang.joker.shield

/**
 * ADAPTIVE SHIELD: conservative evidence classifier for one authorized endpoint.
 * Only accept observations from authenticated monitors mapped to independently
 * verified network fault domains by the caller. No probing, routing or claims
 * of censorship. A diagnosis is not authorization to switch nodes.
 */
internal object AdaptiveEvidence {
    enum class Health { UNKNOWN, TCP_ONLY, TUNNEL_VERIFIED, UNREACHABLE, AUTH_REJECTED }
    enum class State { STOPPED, LOCAL_OFFLINE, AUTH_FAILURE, HEALTHY_LOCAL, PATH_DISAGREEMENT,
        CORROBORATED_UNREACHABLE, CONFLICTING_EVIDENCE, INSUFFICIENT_EVIDENCE }
    data class Observation(val domain: String, val node: String, val configuration: Long,
                           val observedAtMs: Long, val health: Health)
    data class Input(val node: String, val configuration: Long, val nowMs: Long,
                     val wantsVpn: Boolean, val networkAvailable: Boolean,
                     val local: Health, val observations: List<Observation>,
                     val localObservedAtMs: Long? = null)
    data class Decision(val state: State, val healthyDomains: Int = 0, val failedDomains: Int = 0)
    private const val AGE_MS = 30_000L
    private val idPattern = Regex("[A-Za-z0-9_-]{1,48}")

    fun classify(input: Input): Decision {
        require(input.nowMs >= 0 && input.configuration > 0 && input.node.matches(idPattern))
        require(input.observations.size <= 64)
        if (!input.wantsVpn) return Decision(State.STOPPED)
        if (!input.networkAvailable) return Decision(State.LOCAL_OFFLINE)
        if (input.local == Health.AUTH_REJECTED) return Decision(State.AUTH_FAILURE)
        // Missing, future or expired local measurements cannot establish health or outage.
        // Authentication rejection remains fail-closed until explicitly resolved by the caller.
        val local = if (input.localObservedAtMs?.let {
                it >= 0 && it <= input.nowMs && input.nowMs - it <= AGE_MS
            } == true) input.local else Health.UNKNOWN
        // Each domain has at most one vote. Contradictions within a domain
        // abstain; TCP-only and unknown observations never prove tunnel health.
        val current = input.observations.filter {
            it.node == input.node && it.configuration == input.configuration &&
                it.domain.matches(idPattern) && it.observedAtMs >= 0 &&
                it.observedAtMs <= input.nowMs && input.nowMs - it.observedAtMs <= AGE_MS
        }.groupBy { it.domain }
        var good = 0
        var bad = 0
        var conflict = false
        for (domain in current.values) {
            val signals = domain.map { it.health }.toSet()
            val verified = Health.TUNNEL_VERIFIED in signals
            val failed = Health.UNREACHABLE in signals
            val auth = Health.AUTH_REJECTED in signals
            when {
                auth || (verified && failed) -> conflict = true
                verified -> good++
                failed -> bad++
            }
        }
        val state = when {
            conflict || (good > 0 && bad > 0) -> State.CONFLICTING_EVIDENCE
            local == Health.TUNNEL_VERIFIED && bad > 0 -> State.CONFLICTING_EVIDENCE
            local == Health.TUNNEL_VERIFIED -> State.HEALTHY_LOCAL
            local == Health.UNREACHABLE && good >= 2 -> State.PATH_DISAGREEMENT
            local == Health.UNREACHABLE && bad >= 2 -> State.CORROBORATED_UNREACHABLE
            else -> State.INSUFFICIENT_EVIDENCE
        }
        return Decision(state, good, bad)
    }
}
