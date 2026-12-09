package com.v2ray.ang.joker.shield

fun main() {
    var count = 0
    for (event in ShieldLifecycleObserver.Event.entries) {
        for (lockdown in ShieldLifecycleObserver.Lockdown.entries) {
            val result = ShieldLifecycleObserver.diagnostic(event, lockdown)
            check(result == "GLOBAL_SHIELD observe_only event=${event.name} lockdown=${lockdown.name} tunnel=UNVERIFIED")
            check("PROTECTED" !in result)
            count++
        }
    }
    println("ShieldLifecycleObserver: $count scenarios passed")
}
