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
    val flags = listOf<Boolean?>(null, false, true)
    for (alwaysOn in flags) for (lockdown in flags) {
        val expected = when {
            alwaysOn == true && lockdown == true -> ShieldLifecycleObserver.Lockdown.ENABLED
            alwaysOn == null || lockdown == null -> ShieldLifecycleObserver.Lockdown.UNKNOWN
            alwaysOn == false && lockdown == true -> ShieldLifecycleObserver.Lockdown.UNKNOWN
            else -> ShieldLifecycleObserver.Lockdown.DISABLED
        }
        check(ShieldLifecycleObserver.classifyLockdown(alwaysOn, lockdown) == expected)
        count++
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
    val journal = ShieldHealthJournal()
    val lost = ShieldLifecycleObserver.Event.NETWORK_LOST
    val reload = ShieldLifecycleObserver.Event.RELOAD_FAILED
    val probe = ShieldLifecycleObserver.Event.CORE_PROBE_FAILED
    val start = ShieldLifecycleObserver.Event.CORE_STARTED
    check(journal.record(lost, 0).networkLosses == 1); count++
    check(journal.record(reload, 1000).reloadFailures == 1); count++
    val summary = journal.record(probe, 2000)
    check(summary == ShieldHealthJournal.Summary(1,1,1,3,false)); count++
    check(journal.record(start, 59999).networkLosses == 1); count++
    check(journal.record(start, 60000).networkLosses == 0); count++
    check(journal.record(start, 62000).probeFailures == 0); count++
    val burst = ShieldHealthJournal()
    repeat(64) { burst.record(lost, 0) }
    check(burst.record(reload, 1) == ShieldHealthJournal.Summary(63,1,0,64,true)); count++
    check(!burst.record(start, 60000).truncated); count++
    check(burst.record(start, 1).truncated); count++
    check(burst.record(start, 2).observedEvents == 1); count++
    check(burst.record(start, -1).observedEvents == 0); count++
    val line = ShieldLifecycleObserver.recordDiagnostic(start, ShieldLifecycleObserver.Lockdown.UNKNOWN, 0)
    check("tunnel=UNVERIFIED" in line && "events=1" in line && "PROTECTED" !in line); count++
    val local = LocalCoreObservation()
    val token = local.capture()
    val unknown = LocalCoreObservation.Snapshot(LocalCoreObservation.State.UNKNOWN, null)
    check(local.snapshot(token, 0) == unknown); count++
    check(!local.record(token, true, -1)); count++
    check(local.record(token, true, 100)); count++
    check(local.snapshot(token, 100).state == LocalCoreObservation.State.CORE_RESPONSE); count++
    check(local.snapshot(token, 30100).observedAtMs == 100L); count++
    check(local.snapshot(token, 30101) == unknown); count++
    check(local.snapshot(token, 99) == unknown); count++
    check(!local.record(token, false, 99)); count++
    check(local.record(token, false, 200)); count++
    check(local.snapshot(token, 200).state == LocalCoreObservation.State.CORE_NO_RESPONSE); count++
    local.invalidate()
    check(local.snapshot(token, 200) == unknown); count++
    check(!local.record(token, true, 201)); count++
    val fresh = local.capture()
    check(local.snapshot(fresh, 201) == unknown); count++
    check(local.record(fresh, true, 201)); count++
    check(local.snapshot(fresh, 201).state == LocalCoreObservation.State.CORE_RESPONSE); count++
    check(local.snapshot(token, 201) == unknown); count++
    val delivery = LocalCoreObservation()
    val deliveryToken = delivery.capture()
    check(!delivery.recordFresh(deliveryToken, true, 1, 30002)); count++
    check(delivery.snapshot(deliveryToken, 30002) == unknown); count++
    check(!delivery.recordFresh(deliveryToken, true, 10, 9)); count++
    check(!delivery.recordFresh(deliveryToken, true, -1, 10)); count++
    check(delivery.recordFresh(deliveryToken, true, 100, 30100)); count++
    check(delivery.snapshot(deliveryToken, 30100).observedAtMs == 100L); count++
    check(delivery.snapshot(deliveryToken, 30101) == unknown); count++
    delivery.invalidate()
    check(!delivery.recordFresh(deliveryToken, false, 30100, 30100)); count++
    check(delivery.recordFresh(delivery.capture(), false, 30100, 30101)); count++
    println("ShieldLifecycleObserver: $count scenarios passed")
}
