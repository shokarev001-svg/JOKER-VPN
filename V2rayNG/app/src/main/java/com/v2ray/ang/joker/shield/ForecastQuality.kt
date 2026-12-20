package com.v2ray.ang.joker.shield

import kotlin.math.abs

/**
 * Offline AI CORE forecast evaluation; no authority to alter VPN behavior.
 * Caller must provide independently recorded, non-overlapping forecast/outcome
 * pairs from the same authorized resource stream. No user or traffic data.
 */
internal object ForecastQuality {
    enum class State { INSUFFICIENT, BELOW_BASELINE, ADVISORY_ONLY }
    data class Pairing(val issuedAtMs: Long, val measuredAtMs: Long,
                       val baseline: Int, val predicted: Int, val actual: Int)
    data class Result(val state: State, val forecastMae: Double? = null,
                      val baselineMae: Double? = null,
                      val observedPressure: Int = 0, val missedPressure: Int = 0,
                      val falseWarnings: Int = 0)
    private const val HORIZON = 180_000L
    private const val MIN_SAMPLES = 20

    fun evaluate(pairs: List<Pairing>): Result {
        if (pairs.size !in MIN_SAMPLES..120) return Result(State.INSUFFICIENT)
        if (pairs.any {
                it.issuedAtMs < 0 || it.measuredAtMs < it.issuedAtMs ||
                it.measuredAtMs - it.issuedAtMs !in HORIZON..(HORIZON + 15_000L) ||
                it.baseline !in 0..100 || it.predicted !in 0..100 || it.actual !in 0..100
            } || pairs.zipWithNext().any { (a,b) -> b.issuedAtMs <= a.measuredAtMs })
            return Result(State.INSUFFICIENT)
        val error = pairs.map { abs(it.predicted - it.actual) }.average()
        val baseline = pairs.map { abs(it.baseline - it.actual) }.average()
        // A forecast must demonstrate a meaningful gain over persistence.
        // Equal zero-error results do not establish incremental value.
        // Do not let a good average hide a missed resource-pressure warning.
        val observedPressure = pairs.count { it.actual >= 85 }
        val missedPressure = pairs.count { it.actual >= 85 && it.predicted < 80 }
        val falseWarnings = pairs.count { it.actual < 80 && it.predicted >= 80 }
        val state = if (missedPressure == 0 && baseline - error >= 2.0 && error <= baseline * 0.8 && error <= 10.0)
            State.ADVISORY_ONLY else State.BELOW_BASELINE
        return Result(state, error, baseline, observedPressure, missedPressure, falseWarnings)
    }
}
