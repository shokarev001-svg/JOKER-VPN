package com.v2ray.ang.joker.shield

import kotlin.math.abs

/**
 * Offline AI CORE forecast evaluation; no authority to alter VPN behavior.
 * Caller must provide independently recorded, non-overlapping forecast/outcome
 * pairs from the same authorized resource stream. No user or traffic data.
 */
internal object ForecastQuality {
    enum class State { INSUFFICIENT, BELOW_BASELINE, ADVISORY_ONLY }
    enum class PressureEvidence { NOT_EVALUATED, NO_EVENTS, MISSED_EVENTS, OBSERVED_WITHOUT_MISSES }
    data class Pairing(val issuedAtMs: Long, val measuredAtMs: Long,
                       val baseline: Int, val predicted: Int, val actual: Int)
    data class Result(val state: State, val forecastMae: Double? = null,
                      val baselineMae: Double? = null,
                      val observedPressure: Int = 0, val missedPressure: Int = 0,
                      val falseWarnings: Int = 0) {
        // Descriptive evidence only, not a statistical reliability guarantee.
        val pressureEvidence: PressureEvidence
            get() = when {
                state == State.INSUFFICIENT -> PressureEvidence.NOT_EVALUATED
                observedPressure == 0 -> PressureEvidence.NO_EVENTS
                missedPressure > 0 -> PressureEvidence.MISSED_EVENTS
                else -> PressureEvidence.OBSERVED_WITHOUT_MISSES
            }
    }
    data class Calibration(val proposedOffset: Int, val originalMae: Double,
                           val adjustedMae: Double)

    /**
     * Offline experiment only. Fit a bounded bias on earlier samples and
     * compare on a strictly later holdout. Never applies the offset at runtime.
     */
    fun assessCalibration(training: List<Pairing>, holdout: List<Pairing>): Calibration? {
        if (evaluate(training).state == State.INSUFFICIENT) return null
        val original = evaluate(holdout)
        if (original.state == State.INSUFFICIENT ||
            training.last().measuredAtMs >= holdout.first().issuedAtMs ||
            holdout.first().issuedAtMs - training.last().measuredAtMs > MAX_CALIBRATION_GAP) return null
        val errors = training.map { it.actual - it.predicted }.sorted()
        val offset = ((errors[(errors.size - 1) / 2] + errors[errors.size / 2]) / 2)
            .coerceIn(-5, 5)
        if (offset == 0) return null
        val adjusted = evaluate(holdout.map {
            it.copy(predicted = (it.predicted + offset).coerceIn(0, 100))
        })
        val oldMae = original.forecastMae ?: return null
        val newMae = adjusted.forecastMae ?: return null
        if (adjusted.state != State.ADVISORY_ONLY || oldMae - newMae < 1.0 ||
            adjusted.falseWarnings > original.falseWarnings ||
            adjusted.missedPressure > original.missedPressure) return null
        // Reject a correction that helps one half while hurting the other.
        // Compare chronological halves without refitting the offset.
        val midpoint = holdout.size / 2
        for (segment in listOf(holdout.take(midpoint), holdout.drop(midpoint))) {
            val before = segment.map { abs(it.predicted - it.actual) }.average()
            val after = segment.map {
                abs((it.predicted + offset).coerceIn(0, 100) - it.actual)
            }.average()
            if (after > before) return null
        }
        return Calibration(offset, oldMae, newMae)
    }

    /**
     * In-memory experiment for a single authorized CPU or memory stream.
     * Caller supplies trusted monotonic timestamps; no persistence or network I/O.
     * Forecasts are recorded separately before outcomes, with one pending record.
     */
    class Journal {
        private data class Pending(val timeMs: Long, val baseline: Int, val predicted: Int)
        private var pending: Pending? = null
        private var lastTimeMs = -1L
        private val completed = ArrayList<Pairing>()

        @Synchronized
        fun begin(timeMs: Long, baseline: Int, predicted: Int): Boolean {
            if (timeMs < 0 || timeMs <= lastTimeMs || baseline !in 0..100 ||
                predicted !in 0..100) return false
            val previous = pending
            if (previous != null && timeMs - previous.timeMs <= HORIZON + 15_000L)
                return false
            pending = Pending(timeMs, baseline, predicted)
            lastTimeMs = timeMs
            return true
        }

        @Synchronized
        fun observe(timeMs: Long, actual: Int): Boolean {
            val forecast = pending ?: return false
            if (timeMs <= lastTimeMs || actual !in 0..100) return false
            val age = timeMs - forecast.timeMs
            if (age < HORIZON) return false
            lastTimeMs = timeMs
            pending = null
            if (age > HORIZON + 15_000L) return false
            if (completed.size == 120) completed.removeAt(0)
            completed.add(Pairing(forecast.timeMs, timeMs,
                forecast.baseline, forecast.predicted, actual))
            return true
        }

        @Synchronized
        fun snapshot(): List<Pairing> = completed.toList()
    }

    enum class ServerSlot { PRIMARY, RESERVE }
    enum class Resource { CPU, MEMORY }

    /** Four isolated local diagnostic streams. No automatic runtime actions.
     * Slot assignments must remain fixed for this object's lifetime.
     */
    class ResourceJournals {
        private val streams = ServerSlot.values().associateWith {
            Resource.values().associateWith { Journal() }
        }

        private fun stream(slot: ServerSlot, resource: Resource): Journal =
            streams.getValue(slot).getValue(resource)

        fun begin(slot: ServerSlot, resource: Resource, timeMs: Long,
                  baseline: Int, predicted: Int): Boolean =
            stream(slot, resource).begin(timeMs, baseline, predicted)

        fun observe(slot: ServerSlot, resource: Resource, timeMs: Long,
                    actual: Int): Boolean =
            stream(slot, resource).observe(timeMs, actual)

        fun snapshot(slot: ServerSlot, resource: Resource): List<Pairing> =
            stream(slot, resource).snapshot()

        fun quality(slot: ServerSlot, resource: Resource): Result =
            evaluate(snapshot(slot, resource))

        /** Diagnostic proposal from the latest 40 completed pairs only.
         * Requires fresh, closely spaced observations on the same local stream.
         * Never installs or applies a correction.
         */
        fun calibration(slot: ServerSlot, resource: Resource, nowMs: Long): Calibration? {
            val pairs = snapshot(slot, resource).takeLast(40)
            if (pairs.size != 40 || nowMs < pairs.last().measuredAtMs ||
                nowMs - pairs.last().measuredAtMs > MAX_CALIBRATION_GAP ||
                pairs.zipWithNext().any { (a, b) ->
                    b.issuedAtMs - a.measuredAtMs > MAX_CALIBRATION_GAP
                }) return null
            return assessCalibration(pairs.take(20), pairs.drop(20))
        }
    }

    private const val HORIZON = 180_000L
    private const val MIN_SAMPLES = 20
    private const val MAX_CALIBRATION_GAP = 900_000L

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
        val baselineFalseWarnings = pairs.count { it.actual < 80 && it.baseline >= 80 }
        // Low numeric error alone does not justify more false warnings than persistence.
        val state = if (missedPressure == 0 && falseWarnings <= baselineFalseWarnings &&
            baseline - error >= 2.0 && error <= baseline * 0.8 && error <= 10.0)
            State.ADVISORY_ONLY else State.BELOW_BASELINE
        return Result(state, error, baseline, observedPressure, missedPressure, falseWarnings)
    }
}
