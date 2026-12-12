package com.v2ray.ang.joker.shield

fun main() {
    val pass = TrafficSafetyPolicy.Evidence.PASS
    val safe = TrafficSafetyPolicy.Input(true, true, true, 1, 1, true,
        pass, pass, pass, pass, 1000, 1000, networkGeneration = 7, evidenceNetworkGeneration = 7)
    val good = NodeSelectionPolicy.Node("a", 0, NodeSelectionPolicy.Health.TUNNEL_VERIFIED, 1000)
    val candidate = NodeSelectionPolicy.Node("b", 1, NodeSelectionPolicy.Health.TCP_ONLY, 1000)
    val base = ShieldCoordinator.Input(safe, listOf(good, candidate), "a", 0, evidenceNodeId = "a")
    var checks = 0
    fun verify(i: ShieldCoordinator.Input, action: ShieldCoordinator.Action) {
        check(ShieldCoordinator.decide(i).action == action)
        checks++
    }
    verify(base, ShieldCoordinator.Action.PROTECTED)
    verify(base.copy(evidenceNodeId = null), ShieldCoordinator.Action.RECHECK)
    verify(base.copy(evidenceNodeId = "b"), ShieldCoordinator.Action.RECHECK)
    verify(base.copy(currentId = "b", nodes = listOf(candidate.copy(health = NodeSelectionPolicy.Health.TUNNEL_VERIFIED))), ShieldCoordinator.Action.RECHECK)
    verify(base.copy(safety = safe.copy(userWantsVpn = false)), ShieldCoordinator.Action.STOPPED)
    verify(base.copy(safety = safe.copy(osLockdownConfirmed = false)), ShieldCoordinator.Action.REQUIRE_LOCKDOWN)
    verify(base.copy(safety = safe.copy(configurationValid = false)), ShieldCoordinator.Action.HOLD_UNSAFE)
    verify(base.copy(safety = safe.copy(dns = TrafficSafetyPolicy.Evidence.FAIL)), ShieldCoordinator.Action.HOLD_UNSAFE)
    verify(base.copy(safety = safe.copy(networkAvailable = false)), ShieldCoordinator.Action.WAIT_NETWORK)
    verify(base.copy(safety = safe.copy(sessionGeneration = 2)), ShieldCoordinator.Action.RECHECK)
    verify(base.copy(safety = safe.copy(networkGeneration = 8)), ShieldCoordinator.Action.RECHECK)
    verify(base.copy(safety = safe.copy(evidenceNetworkGeneration = -1)), ShieldCoordinator.Action.RECHECK)
    verify(base.copy(safety = safe.copy(networkGeneration = 8, evidenceNetworkGeneration = 8)), ShieldCoordinator.Action.PROTECTED)
    verify(base.copy(safety = safe.copy(ipv6 = TrafficSafetyPolicy.Evidence.UNKNOWN)), ShieldCoordinator.Action.RECHECK)
    verify(base.copy(nodes = emptyList()), ShieldCoordinator.Action.WAIT_NODE)
    verify(base.copy(nodes = listOf(good.copy(health = NodeSelectionPolicy.Health.AUTH_REJECTED), candidate)), ShieldCoordinator.Action.HOLD_UNSAFE)
    for (n in 0..5) {
        val i = base.copy(nodes = listOf(candidate), failures = n, jitterMs = 100)
        val d = ShieldCoordinator.decide(i)
        if (n == 5) check(d.action == ShieldCoordinator.Action.RETRIES_EXHAUSTED)
        else {
            check(d.action == ShieldCoordinator.Action.VERIFY_CANDIDATE)
            check(d.nodeId == "b")
            check(d.delayMs == (1000L shl n) + 100)
            check(d.failures == n + 1)
        }
        checks++
    }
    check(ShieldCoordinator.decide(base.copy(failures = 5)).failures == 0)
    checks++
    // A verified node must not turn stale or incomplete traffic evidence
    // into a protected status, including after a network/session change.
    verify(base.copy(safety = safe.copy(nowMs = 31001), nodes = listOf(good.copy(observedAtMs = 31001))), ShieldCoordinator.Action.RECHECK)
    for (t in TrafficSafetyPolicy.Evidence.entries)
        for (d in TrafficSafetyPolicy.Evidence.entries)
            for (v4 in TrafficSafetyPolicy.Evidence.entries)
                for (v6 in TrafficSafetyPolicy.Evidence.entries) {
                    val evidence = listOf(t, d, v4, v6)
                    val expected = when {
                        TrafficSafetyPolicy.Evidence.FAIL in evidence -> ShieldCoordinator.Action.HOLD_UNSAFE
                        evidence.all { it == pass } -> ShieldCoordinator.Action.PROTECTED
                        else -> ShieldCoordinator.Action.RECHECK
                    }
                    verify(base.copy(safety = safe.copy(tunnel = t, dns = d, ipv4 = v4, ipv6 = v6)), expected)
                }
    // An explicit stop wins even with a healthy node and recent evidence.
    for (n in 0..5) {
        verify(base.copy(failures = n, safety = safe.copy(userWantsVpn = false)), ShieldCoordinator.Action.STOPPED)
    }
    println("ShieldCoordinator: $checks scenarios passed")
}
