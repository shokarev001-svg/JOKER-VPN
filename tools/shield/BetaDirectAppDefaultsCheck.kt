package com.v2ray.ang.joker.shield

fun main() {
    val expected = setOf("ru.rostel", "ru.sberbankmobile", "com.avito.android")
    var accepted = 0
    for (mask in 0 until 64) {
        fun bit(n: Int) = mask and (1 shl n) != 0
        val state = BetaDirectAppDefaults.Snapshot(bit(0), bit(1), bit(2), bit(3), bit(4), bit(5))
        val proposal = BetaDirectAppDefaults.propose(state)
        if (mask == 1) {
            checkNotNull(proposal)
            check(proposal.enabled && proposal.bypass && proposal.selected == expected)
            accepted++
        } else {
            check(proposal == null) { "Unexpected default on snapshot $mask" }
        }
    }
    check(accepted == 1)
    println("64/64 policy states passed: one eligible fresh install, 63 preserved or blocked")
}
