package com.v2ray.ang.joker.shield

fun main() {
    val good = AdaptiveEvidence.Health.TUNNEL_VERIFIED
    val bad = AdaptiveEvidence.Health.UNREACHABLE
    val tcp = AdaptiveEvidence.Health.TCP_ONLY
    val auth = AdaptiveEvidence.Health.AUTH_REJECTED
    val unknown = AdaptiveEvidence.Health.UNKNOWN
    val base = AdaptiveEvidence.Input("node_a", 1, 40000, true, true, bad, emptyList(), localObservedAtMs = 40000)
    fun obs(domain: String, health: AdaptiveEvidence.Health) =
        AdaptiveEvidence.Observation(domain, "node_a", 1, 40000, health)
    var checks = 0
    fun verify(input: AdaptiveEvidence.Input, state: AdaptiveEvidence.State, good: Int = 0, bad: Int = 0) {
        check(AdaptiveEvidence.classify(input) == AdaptiveEvidence.Decision(state, good, bad))
        checks++
    }
    val g1 = obs("network_a", good)
    val g2 = obs("network_b", good)
    val b1 = obs("network_a", bad)
    val b2 = obs("network_b", bad)
    val healthy = base.copy(observations = listOf(g1, g2))
    val failed = base.copy(observations = listOf(b1, b2))
    verify(base, AdaptiveEvidence.State.INSUFFICIENT_EVIDENCE)
    verify(healthy, AdaptiveEvidence.State.PATH_DISAGREEMENT, 2)
    verify(failed, AdaptiveEvidence.State.CORROBORATED_UNREACHABLE, 0, 2)
    verify(healthy.copy(wantsVpn = false), AdaptiveEvidence.State.STOPPED)
    verify(healthy.copy(networkAvailable = false), AdaptiveEvidence.State.LOCAL_OFFLINE)
    verify(healthy.copy(local = auth), AdaptiveEvidence.State.AUTH_FAILURE)
    verify(healthy.copy(local = good), AdaptiveEvidence.State.HEALTHY_LOCAL, 2)
    verify(failed.copy(local = good), AdaptiveEvidence.State.CONFLICTING_EVIDENCE, 0, 2)
    verify(base.copy(observations = listOf(g1, g1, g1)), AdaptiveEvidence.State.INSUFFICIENT_EVIDENCE, 1)
    verify(base.copy(observations = listOf(g1, b1, g2)), AdaptiveEvidence.State.CONFLICTING_EVIDENCE, 1)
    verify(base.copy(observations = listOf(g1, b2)), AdaptiveEvidence.State.CONFLICTING_EVIDENCE, 1, 1)
    verify(base.copy(observations = listOf(g1, obs("network_b", auth))), AdaptiveEvidence.State.CONFLICTING_EVIDENCE, 1)
    verify(base.copy(observations = listOf(obs("network_a", tcp), obs("network_b", tcp))), AdaptiveEvidence.State.INSUFFICIENT_EVIDENCE)
    verify(healthy.copy(local = unknown), AdaptiveEvidence.State.INSUFFICIENT_EVIDENCE, 2)
    verify(base.copy(observations = listOf(g1, g2.copy(observedAtMs = 9999))), AdaptiveEvidence.State.INSUFFICIENT_EVIDENCE, 1)
    verify(base.copy(observations = listOf(g1, g2.copy(observedAtMs = 10000))), AdaptiveEvidence.State.PATH_DISAGREEMENT, 2)
    verify(base.copy(observations = listOf(g1, g2.copy(observedAtMs = 40001))), AdaptiveEvidence.State.INSUFFICIENT_EVIDENCE, 1)
    verify(base.copy(observations = listOf(g1, g2.copy(configuration = 2))), AdaptiveEvidence.State.INSUFFICIENT_EVIDENCE, 1)
    verify(base.copy(observations = listOf(g1, g2.copy(node = "node_b"))), AdaptiveEvidence.State.INSUFFICIENT_EVIDENCE, 1)
    verify(base.copy(observations = listOf(g1, g2.copy(domain = ""))), AdaptiveEvidence.State.INSUFFICIENT_EVIDENCE, 1)
    verify(failed.copy(localObservedAtMs = null), AdaptiveEvidence.State.INSUFFICIENT_EVIDENCE, 0, 2)
    verify(failed.copy(localObservedAtMs = 9999), AdaptiveEvidence.State.INSUFFICIENT_EVIDENCE, 0, 2)
    verify(failed.copy(localObservedAtMs = 10000), AdaptiveEvidence.State.CORROBORATED_UNREACHABLE, 0, 2)
    verify(failed.copy(localObservedAtMs = 40001), AdaptiveEvidence.State.INSUFFICIENT_EVIDENCE, 0, 2)
    verify(failed.copy(localObservedAtMs = -1), AdaptiveEvidence.State.INSUFFICIENT_EVIDENCE, 0, 2)
    verify(healthy.copy(localObservedAtMs = null, local = good), AdaptiveEvidence.State.INSUFFICIENT_EVIDENCE, 2)
    verify(healthy.copy(localObservedAtMs = null, local = auth), AdaptiveEvidence.State.AUTH_FAILURE)
    println("AdaptiveEvidence: $checks scenarios passed")
}
