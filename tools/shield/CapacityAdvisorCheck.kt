package com.v2ray.ang.joker.shield

fun main() {
    val now = 300000L
    fun samples(cpu: List<Int>, mem: List<Int> = List(cpu.size) { 40 }) =
        cpu.mapIndexed { i, c -> CapacityAdvisor.Sample((i + 1) * 60000L, c, mem[i]) }
    var checks = 0
    fun verify(data: List<CapacityAdvisor.Sample>, expected: CapacityAdvisor.State, at: Long = now) {
        check(CapacityAdvisor.assess(at, data).state == expected)
        checks++
    }
    val normal = samples(listOf(40,40,40,40,40))
    verify(normal, CapacityAdvisor.State.NORMAL)
    verify(samples(listOf(40,50,60,70,80)), CapacityAdvisor.State.WATCH)
    verify(samples(listOf(70,80,85,90,90)), CapacityAdvisor.State.SUSTAINED_PRESSURE)
    verify(samples(List(5){40}, listOf(70,80,85,90,90)), CapacityAdvisor.State.SUSTAINED_PRESSURE)
    verify(samples(listOf(40,40,100,40,40)), CapacityAdvisor.State.NORMAL)
    verify(samples(listOf(40,40,40,40,100)), CapacityAdvisor.State.NORMAL)
    verify(normal.take(4), CapacityAdvisor.State.INSUFFICIENT)
    verify(normal, CapacityAdvisor.State.INSUFFICIENT, 360001L)
    verify(normal, CapacityAdvisor.State.NORMAL, 360000L)
    verify(normal.reversed(), CapacityAdvisor.State.INSUFFICIENT)
    verify(normal.map { it.copy(timeMs = 1) }, CapacityAdvisor.State.INSUFFICIENT)
    verify(normal.map { it.copy(cpuPercent = 101) }, CapacityAdvisor.State.INSUFFICIENT)
    verify(normal.map { it.copy(memoryPercent = -1) }, CapacityAdvisor.State.INSUFFICIENT)
    verify(normal, CapacityAdvisor.State.INSUFFICIENT, now - 1)
    verify(normal, CapacityAdvisor.State.INSUFFICIENT, -1)
    verify(normal + normal, CapacityAdvisor.State.INSUFFICIENT)
    verify(samples(listOf(100,100,100,100,100)), CapacityAdvisor.State.SUSTAINED_PRESSURE)
    check(CapacityAdvisor.assess(now, samples(listOf(100,100,100,100,100))).projectedCpu == 100)
    checks++
    check(CapacityAdvisor.assess(now, samples(List(5){0}, List(5){0})).projectedCpu == 0)
    checks++
    println("CapacityAdvisor: $checks scenarios passed")
}
