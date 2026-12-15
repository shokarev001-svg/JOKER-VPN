package com.v2ray.ang.joker.shield

/**
 * AI CORE capacity baseline. Deterministic robust trend estimator, not a trained
 * model. Advisory only; no routing, networking, credentials or user traffic.
 * Samples must come from authorized monitoring using one monotonic time base.
 */
internal object CapacityAdvisor {
    data class Sample(val timeMs: Long, val cpuPercent: Int, val memoryPercent: Int)
    enum class State { INSUFFICIENT, NORMAL, WATCH, SUSTAINED_PRESSURE }
    data class Result(val state: State, val projectedCpu: Int? = null,
                      val projectedMemory: Int? = null)
    private const val STEP_MS = 60_000L

    fun assess(nowMs: Long, samples: List<Sample>): Result {
        if (nowMs < 0 || samples.size !in 5..12) return Result(State.INSUFFICIENT)
        if (samples.any { it.timeMs < 0 || it.timeMs > nowMs ||
                    it.cpuPercent !in 0..100 || it.memoryPercent !in 0..100 })
            return Result(State.INSUFFICIENT)
        val window = samples.takeLast(5)
        if (nowMs - window.last().timeMs > STEP_MS ||
            samples.zipWithNext().any { (a,b) -> b.timeMs - a.timeMs !in 45_000L..75_000L })
            return Result(State.INSUFFICIENT)
        fun predict(values: List<Int>): Int {
            val slopes = window.zipWithNext().mapIndexed { i, (a,b) ->
                (values[i + 1] - values[i]) * STEP_MS.toDouble() / (b.timeMs - a.timeMs)
            }.sorted()
            val slope = (slopes[1] + slopes[2]) / 2
            val level = values.takeLast(3).sorted()[1]
            return (level + 3 * slope.coerceIn(-10.0, 10.0)).toInt().coerceIn(0, 100)
        }
        val cpu = window.map { it.cpuPercent }
        val memory = window.map { it.memoryPercent }
        val pCpu = predict(cpu)
        val pMem = predict(memory)
        val state = when {
            cpu.takeLast(3).all { it >= 85 } || memory.takeLast(3).all { it >= 85 } ->
                State.SUSTAINED_PRESSURE
            pCpu >= 80 || pMem >= 80 -> State.WATCH
            else -> State.NORMAL
        }
        return Result(state, pCpu, pMem)
    }
}
