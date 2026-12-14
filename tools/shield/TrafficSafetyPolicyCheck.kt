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
    checkSessionProtectionModes()
    checkAppRoutingPlans()
}

private fun checkSessionProtectionModes() {
    val policy = SessionProtectionPolicy
    val session = SessionProtectionPolicy.Mode.SESSION_ONLY
    val strict = SessionProtectionPolicy.Mode.STRICT
    val s = SessionProtectionPolicy.Input(session, true, false, false, true, false)
    fun expect(input: SessionProtectionPolicy.Input, state: SessionProtectionPolicy.State) {
        val result = policy.evaluate(input)
        check(result.state == state)
        check(!result.mayReportProtected)
    }
    expect(s, SessionProtectionPolicy.State.SESSION_ACTIVE_UNVERIFIED)
    expect(s.copy(recoveryNeeded = true), SessionProtectionPolicy.State.SESSION_RECOVERY_UNVERIFIED)
    expect(s.copy(interfaceRetained = false), SessionProtectionPolicy.State.SESSION_INTERFACE_LOST)
    expect(s.copy(userWantsVpn = false, recoveryNeeded = true), SessionProtectionPolicy.State.DIRECT_ACCESS_EXPECTED)
    expect(s.copy(userWantsVpn = false, alwaysOn = true, lockdown = true), SessionProtectionPolicy.State.SYSTEM_MANAGED_STOP)
    expect(s.copy(userWantsVpn = false, alwaysOn = true), SessionProtectionPolicy.State.SYSTEM_MANAGED_STOP)
    expect(s.copy(alwaysOn = true, lockdown = true), SessionProtectionPolicy.State.MODE_CONFLICT)
    expect(s.copy(alwaysOn = true), SessionProtectionPolicy.State.MODE_CONFLICT)
    expect(s.copy(lockdown = true), SessionProtectionPolicy.State.SYSTEM_SETTINGS_UNKNOWN)
    expect(s.copy(alwaysOn = null), SessionProtectionPolicy.State.SYSTEM_SETTINGS_UNKNOWN)
    expect(s.copy(lockdown = null, userWantsVpn = false), SessionProtectionPolicy.State.SYSTEM_SETTINGS_UNKNOWN)
    expect(s.copy(mode = strict), SessionProtectionPolicy.State.STRICT_SETUP_REQUIRED)
    expect(s.copy(mode = strict, userWantsVpn = false), SessionProtectionPolicy.State.STRICT_SETUP_REQUIRED)
    val st = s.copy(mode = strict, alwaysOn = true, lockdown = true)
    expect(st, SessionProtectionPolicy.State.STRICT_ACTIVE)
    expect(st.copy(recoveryNeeded = true), SessionProtectionPolicy.State.STRICT_RECOVERY)
    expect(st.copy(interfaceRetained = false), SessionProtectionPolicy.State.STRICT_RECOVERY)
    expect(st.copy(userWantsVpn = false), SessionProtectionPolicy.State.SYSTEM_MANAGED_STOP)
    for (mode in SessionProtectionPolicy.Mode.entries)
        for (wants in listOf(false, true))
            for (always in listOf(null, false, true))
                for (lock in listOf(null, false, true))
                    for (retained in listOf(false, true))
                        for (recovery in listOf(false, true)) {
                            val input = SessionProtectionPolicy.Input(mode, wants, always, lock, retained, recovery)
                            val result = policy.evaluate(input)
                            check(!result.mayReportProtected)
                            if (result.state == SessionProtectionPolicy.State.DIRECT_ACCESS_EXPECTED)
                                check(!wants && mode == session && always == false && lock == false)
                        }
    println("SessionProtectionPolicy: 17 specific and 144 exhaustive status scenarios checked")
}

private fun checkAppRoutingPlans() {
    val self = "test.vpn"
    check(BetaRoutingDefaults.isNewInstall(10, 10))
    check(!BetaRoutingDefaults.isNewInstall(0, 0))
    check(!BetaRoutingDefaults.isNewInstall(10, 20))
    val defaults = AppRoutingPlan.create(true, true, BetaDirectAppDefaults.packages, self)
    check(defaults == AppRoutingPlan.Plan(AppRoutingPlan.Mode.EXCLUDE,
        setOf(self, "ru.rostel", "ru.sberbankmobile", "com.avito.android")))
    val selected = mutableSetOf("test.bank", "test.public")
    val original = selected.toSet()
    val exclude = AppRoutingPlan.Mode.EXCLUDE
    val include = AppRoutingPlan.Mode.INCLUDE
    for (bypass in listOf(false, true)) {
        check(AppRoutingPlan.create(false, bypass, selected, self) ==
            AppRoutingPlan.Plan(exclude, setOf(self)))
        for (empty in listOf(null, emptySet<String>())) {
            check(AppRoutingPlan.create(true, bypass, empty, self) ==
                AppRoutingPlan.Plan(exclude, setOf(self)))
        }
    }
    val direct = AppRoutingPlan.create(true, true, selected, self)
    check(direct == AppRoutingPlan.Plan(exclude, original + self))
    check(selected == original)
    val only = AppRoutingPlan.create(true, false, selected + self, self)
    check(only == AppRoutingPlan.Plan(include, original))
    check(AppRoutingPlan.create(true, false, setOf(self), self) ==
        AppRoutingPlan.Plan(exclude, setOf(self)))
    selected.clear()
    check(direct.packages == original + self)
    check(only.packages == original)
    println("AppRoutingPlan: 12 assertions passed")
}
