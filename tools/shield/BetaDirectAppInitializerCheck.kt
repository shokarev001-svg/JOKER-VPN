package com.v2ray.ang.joker.shield

private class FakeStore(
    private val initial: BetaDirectAppDefaults.Snapshot,
    private val failAt: String? = null
) : BetaDirectAppInitializer.Store {
    val writes = mutableListOf<String>()
    var selected: Set<String>? = null
    var bypass: Boolean? = null
    var enabled: Boolean? = null
    override fun snapshot() = initial.copy(
        selectionPresent = initial.selectionPresent || selected != null,
        bypassPresent = initial.bypassPresent || bypass != null,
        enabledPresent = initial.enabledPresent || enabled != null
    )
    override fun writeSelection(value: Set<String>): Boolean {
        writes += "selection"
        if (failAt == "selection") return false
        selected = value
        return true
    }
    override fun writeBypass(value: Boolean): Boolean {
        writes += "bypass"
        if (failAt == "bypass") return false
        bypass = value
        return true
    }
    override fun writeEnabled(value: Boolean): Boolean {
        writes += "enabled"
        if (failAt == "enabled") return false
        enabled = value
        return true
    }
}

fun main() {
    val fresh = BetaDirectAppDefaults.Snapshot(true, false, false, false, false, false)
    val ok = FakeStore(fresh)
    check(BetaDirectAppInitializer.initialize(ok) == BetaDirectAppInitializer.Result.APPLIED)
    check(ok.writes == listOf("selection", "bypass", "enabled"))
    check(ok.selected == BetaDirectAppDefaults.packages && ok.bypass == true && ok.enabled == true)
    check(BetaDirectAppInitializer.initialize(ok) == BetaDirectAppInitializer.Result.PRESERVED)
    check(ok.writes.size == 3)
    for (failure in listOf("selection", "bypass", "enabled")) {
        val store = FakeStore(fresh, failure)
        check(BetaDirectAppInitializer.initialize(store) == BetaDirectAppInitializer.Result.WRITE_FAILED)
        check(store.enabled != true)
        val expected = listOf("selection", "bypass", "enabled").take(listOf("selection", "bypass", "enabled").indexOf(failure) + 1)
        check(store.writes == expected)
        // A later manual enable must not reinterpret a partial preset as an include list.
        val self = "test.vpn"
        val plan = AppRoutingPlan.create(true, store.bypass == true, store.selected, self)
        check(plan.mode == AppRoutingPlan.Mode.EXCLUDE) { "Partial preset became an include list after failure at $failure" }
        check(plan.packages == store.selected.orEmpty() + self)
        if (failure != "selection") {
            check(BetaDirectAppInitializer.initialize(store) == BetaDirectAppInitializer.Result.PRESERVED)
            check(store.writes == expected)
        }
    }
    for (state in listOf(fresh.copy(freshInstallVerified = false), fresh.copy(initialized = true),
        fresh.copy(enabledPresent = true), fresh.copy(bypassPresent = true), fresh.copy(selectionPresent = true),
        fresh.copy(lockdownActiveOrUnknown = true))) {
        val store = FakeStore(state)
        check(BetaDirectAppInitializer.initialize(store) == BetaDirectAppInitializer.Result.PRESERVED)
        check(store.writes.isEmpty())
    }
    println("Initializer checks passed: ordered writes, repeated call, failures at each write, preserved settings")
}
