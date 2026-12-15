package com.v2ray.ang.joker.shield

fun main() {
    val p = RecoveryPolicy
    val s = RecoveryPolicy.Signal.entries
    val a = RecoveryPolicy.Action.entries
    var checks = 0
    fun verify(condition: Boolean) { check(condition); checks++ }
    for (n in 0..5) {
        verify(p.decide(s[0], n) == RecoveryPolicy.Decision(a[0]))
        verify(p.decide(s[1], n) == RecoveryPolicy.Decision(a[1], failures = n))
        for (signal in listOf(s[3], s[4], s[6])) {
            verify(p.decide(signal, n) == RecoveryPolicy.Decision(a[3], failures = n))
        }
        for (signal in listOf(s[2], s[5])) {
            for (j in listOf(0L, 500L)) {
                val d = p.decide(signal, n, j)
                verify(if (n == 5) d == RecoveryPolicy.Decision(a[3], failures = n)
                    else d == RecoveryPolicy.Decision(a[2], (1000L shl n) + j, n + 1))
            }
        }
    }
    for (n in listOf(-1, 6)) verify(runCatching { p.decide(s[2], n) }.isFailure)
    for (j in listOf(-1L, 501L)) verify(runCatching { p.decide(s[2], 0, j) }.isFailure)
    println("RecoveryPolicy: $checks checks passed")
}
