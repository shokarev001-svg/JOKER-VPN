package com.v2ray.ang.joker.shield

import java.util.ArrayDeque

/**
 * Experimental on-device online classifier. It learns only from independently
 * confirmed diagnoses, not its own predictions. No networking, persistence,
 * identifiers, subscriber data or connection-control side effects.
 */
class AiCore {
    enum class Network { WIFI, CELLULAR, OTHER }
    enum class Check { PASS, FAIL, NOT_RUN }
    enum class Diagnosis { HEALTHY, LOCAL_NETWORK, SERVER, APP, PATH, UNKNOWN }

    data class Observation(
        val network: Network,
        val endpoint: Check,
        val control: Check,
        val tunnel: Check
    )

    data class Estimate(
        val diagnosis: Diagnosis,
        val samples: Int,
        // Empirical agreement in the matching window; not a calibrated probability.
        val agreement: Double
    )

    private data class Example(val observation: Observation, val diagnosis: Diagnosis)
    private val window = ArrayDeque<Example>()
    private var lastSequence = -1L

    /**
     * Only a trusted diagnostic caller may supply a confirmed label.
     * Sequences are strictly increasing within one session, preventing replay.
     * Unknown or inconsistent evidence must not train the model.
     */
    @Synchronized
    fun learnConfirmed(sequence: Long, observation: Observation, diagnosis: Diagnosis): Boolean {
        if (sequence < 0 || sequence <= lastSequence) return false
        lastSequence = sequence
        if (diagnosis == Diagnosis.UNKNOWN) return false
        if (observation.endpoint == Check.NOT_RUN ||
            observation.control == Check.NOT_RUN ||
            observation.tunnel == Check.NOT_RUN) return false
        if ((diagnosis == Diagnosis.HEALTHY) != (observation.tunnel == Check.PASS)) return false
        if (window.size == MAX_SAMPLES) window.removeFirst()
        window.addLast(Example(observation, diagnosis))
        return true
    }

    @Synchronized
    fun estimate(observation: Observation): Estimate {
        val counts = IntArray(Diagnosis.values().size)
        var total = 0
        for (example in window) {
            if (example.observation == observation) {
                counts[example.diagnosis.ordinal]++
                total++
            }
        }
        if (total == 0) return Estimate(Diagnosis.UNKNOWN, 0, 0.0)
        val best = counts.indices.maxByOrNull { counts[it] } ?: return Estimate(Diagnosis.UNKNOWN, total, 0.0)
        val agreement = counts[best].toDouble() / total
        val diagnosis = if (total >= MIN_SAMPLES && agreement >= MIN_AGREEMENT)
            Diagnosis.values()[best] else Diagnosis.UNKNOWN
        return Estimate(diagnosis, total, agreement)
    }

    // Clear all model state when explicitly starting a new diagnostic session.
    @Synchronized
    fun reset() {
        window.clear()
        lastSequence = -1L
    }

    companion object {
        const val MAX_SAMPLES = 128
        const val MIN_SAMPLES = 12
        const val MIN_AGREEMENT = 0.8
    }
}
