package com.v2ray.ang.joker.shield

fun main() {
    val pass = TrafficSafetyPolicy.Evidence.PASS
    val policy = TrafficSafetyPolicy
    val valid = TrafficSafetyPolicy.Input(true, true, true, 1, 1, true,
        pass, pass, pass, pass, 1000, 1000, networkGeneration = 7, evidenceNetworkGeneration = 7)
    var checks = 0
    fun verify(input: TrafficSafetyPolicy.Input, state: TrafficSafetyPolicy.State) {
        val result = policy.evaluate(input)
        check(result.state == state)
        check(result.mayReportProtected == (state == TrafficSafetyPolicy.State.VERIFIED))
        checks++
    }
    verify(valid, TrafficSafetyPolicy.State.VERIFIED)
    verify(valid.copy(userWantsVpn = false), TrafficSafetyPolicy.State.STOPPED)
    verify(valid.copy(osLockdownConfirmed = false), TrafficSafetyPolicy.State.NEED_LOCKDOWN)
    verify(valid.copy(configurationValid = false), TrafficSafetyPolicy.State.BLOCKED_UNSAFE)
    verify(valid.copy(networkAvailable = false), TrafficSafetyPolicy.State.BLOCKED_PENDING)
    verify(valid.copy(sessionGeneration = 2), TrafficSafetyPolicy.State.BLOCKED_PENDING)
    verify(valid.copy(networkGeneration = 8), TrafficSafetyPolicy.State.BLOCKED_PENDING)
    verify(valid.copy(evidenceNetworkGeneration = 8), TrafficSafetyPolicy.State.BLOCKED_PENDING)
    verify(valid.copy(networkGeneration = -1, evidenceNetworkGeneration = -1), TrafficSafetyPolicy.State.BLOCKED_PENDING)
    verify(valid.copy(evidenceNetworkGeneration = -1), TrafficSafetyPolicy.State.BLOCKED_PENDING)
    verify(valid.copy(networkGeneration = 8, evidenceNetworkGeneration = 8), TrafficSafetyPolicy.State.VERIFIED)
    verify(valid.copy(sessionGeneration = -1, evidenceGeneration = -1), TrafficSafetyPolicy.State.BLOCKED_PENDING)
    verify(valid.copy(observedAtMs = -1), TrafficSafetyPolicy.State.BLOCKED_PENDING)
    verify(valid.copy(nowMs = 999), TrafficSafetyPolicy.State.BLOCKED_PENDING)
    verify(valid.copy(nowMs = 31000), TrafficSafetyPolicy.State.VERIFIED)
    verify(valid.copy(nowMs = 31001), TrafficSafetyPolicy.State.BLOCKED_PENDING)
    for (t in TrafficSafetyPolicy.Evidence.entries)
        for (d in TrafficSafetyPolicy.Evidence.entries)
            for (v4 in TrafficSafetyPolicy.Evidence.entries)
                for (v6 in TrafficSafetyPolicy.Evidence.entries) {
                    val evidence = listOf(t, d, v4, v6)
                    val expected = when {
                        TrafficSafetyPolicy.Evidence.FAIL in evidence -> TrafficSafetyPolicy.State.BLOCKED_UNSAFE
                        evidence.all { it == pass } -> TrafficSafetyPolicy.State.VERIFIED
                        else -> TrafficSafetyPolicy.State.BLOCKED_PENDING
                    }
                    verify(valid.copy(tunnel = t, dns = d, ipv4 = v4, ipv6 = v6), expected)
                }
    println("TrafficSafetyPolicy: $checks scenarios passed")
}
