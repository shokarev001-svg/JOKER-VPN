package com.v2ray.ang.joker.shield

import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

fun main() {
    val gate = NativeOperationGate()
    val start = checkNotNull(gate.tryBegin(NativeOperationGate.Kind.START))
    check(gate.mayContinue(start))
    check(gate.tryBegin(NativeOperationGate.Kind.RELOAD) == null)
    val stop = checkNotNull(gate.requestStop())
    check(gate.stopPendingOrActive())
    check(!gate.mayContinue(start))
    check(!gate.mayContinue(stop))
    check(gate.requestStop() == null)
    check(!gate.tryBeginStop(stop))
    check(!gate.finish(stop))
    check(gate.finish(start))
    check(gate.tryBegin(NativeOperationGate.Kind.START) == null)
    check(gate.tryBegin(NativeOperationGate.Kind.RELOAD) == null)
    check(gate.tryBeginStop(stop))
    check(!gate.tryBeginStop(stop))
    check(gate.stopPendingOrActive())
    check(gate.requestStop() == null)
    check(!gate.finish(start))
    check(gate.finish(stop))
    check(!gate.stopPendingOrActive())
    check(!gate.tryBeginStop(stop))
    val reload = checkNotNull(gate.tryBegin(NativeOperationGate.Kind.RELOAD))
    check(gate.mayContinue(reload))
    check(!gate.mayContinue(start))
    val nextStop = checkNotNull(gate.requestStop())
    check(!gate.mayContinue(reload))
    check(!gate.tryBeginStop(stop))
    check(gate.finish(reload))
    check(gate.tryBeginStop(nextStop))
    check(gate.finish(nextStop))
    check(gate.tryBegin(NativeOperationGate.Kind.STOP) == null)

    // Competing callers cannot enter two mutations at once.
    repeat(40) {
        val concurrent = NativeOperationGate()
        val ready = CountDownLatch(8)
        val go = CountDownLatch(1)
        val attempted = CountDownLatch(8)
        val release = CountDownLatch(1)
        val admitted = AtomicInteger()
        val workers = (0 until 8).map { index ->
            thread {
                ready.countDown()
                check(go.await(5, TimeUnit.SECONDS))
                val ticket = concurrent.tryBegin(if (index % 2 == 0)
                    NativeOperationGate.Kind.START else NativeOperationGate.Kind.RELOAD)
                if (ticket != null) admitted.incrementAndGet()
                attempted.countDown()
                check(release.await(5, TimeUnit.SECONDS))
                if (ticket != null) check(concurrent.finish(ticket))
            }
        }
        check(ready.await(5, TimeUnit.SECONDS))
        go.countDown()
        check(attempted.await(5, TimeUnit.SECONDS))
        check(admitted.get() == 1)
        val pending = checkNotNull(concurrent.requestStop())
        check(!concurrent.tryBeginStop(pending))
        check(!concurrent.mayContinue(pending))
        release.countDown()
        workers.forEach { it.join(5000); check(!it.isAlive) }
        check(concurrent.tryBegin(NativeOperationGate.Kind.START) == null)
        check(concurrent.tryBeginStop(pending))
        check(concurrent.finish(pending))
    }
    println("Native mutation admission checks passed; 40 concurrent rounds; continuation guard checked")
}
