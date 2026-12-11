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
    val epoch = ProbeEpoch()
    val initial = epoch.capture()
    check(epoch.isCurrent(initial)); count++
    epoch.invalidate()
    check(!epoch.isCurrent(initial)); count++
    val next = epoch.capture()
    check(epoch.isCurrent(next)); count++
    epoch.invalidate()
    check(!epoch.isCurrent(next)); count++
    check(!epoch.isCurrent(initial)); count++
    val gate = ReloadGate()
    check(!gate.isActive()); count++
    check(gate.tryAcquire()); count++
    check(gate.isActive()); count++
    check(!gate.tryAcquire()); count++
    gate.release()
    check(!gate.isActive()); count++
    check(gate.tryAcquire()); count++
    gate.release()
    check(!gate.isActive()); count++
    println("ShieldLifecycleObserver: $count scenarios passed")
}
