package com.v2ray.ang.joker.shield

fun main() {
    val clean = BetaDirectAppDefaults.Snapshot(true, false, false, false, false, false)
    val expected = setOf("ru.rostel", "ru.sberbankmobile", "com.avito.android")
    val proposal = checkNotNull(BetaDirectAppDefaults.propose(clean))
    check(proposal.enabled && proposal.bypass && proposal.selected == expected)
    val blocked = listOf(
        clean.copy(freshInstallVerified = false),
        clean.copy(initialized = true),
        clean.copy(enabledPresent = true),
        clean.copy(bypassPresent = true),
        clean.copy(selectionPresent = true),
        clean.copy(lockdownActiveOrUnknown = true),
        clean.copy(enabledPresent = true, bypassPresent = true, selectionPresent = true)
    )
    blocked.forEach { check(BetaDirectAppDefaults.propose(it) == null) }
    println("8 policy cases passed")
}
