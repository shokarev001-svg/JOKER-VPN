package com.v2ray.ang.joker.shield

import java.util.ArrayDeque

/**
 * Offline, prospective evaluation of an advisory diagnostic model.
 * Scores each accepted, independently labeled example BEFORE training on it.
 * No networking, connection selection, identifiers or telemetry.
 */
class HydraEvaluation {
    private val diagnostics = HydraDiagnostics()
    private data class Outcome(val network: AiCore.Network, val predicted: Boolean, val correct: Boolean)
    private val outcomes = ArrayDeque<Outcome>()

    data class Metrics(val labeled: Int, val predictions: Int, val correct: Int) {
        val coverage: Double? get() = if (labeled == 0) null else predictions.toDouble() / labeled
        val accuracy: Double? get() = if (predictions == 0) null else correct.toDouble() / predictions
    }

    @Synchronized
    fun assess(snapshot: Sentinel.Snapshot, nowMs: Long): HydraDiagnostics.Report =
        diagnostics.assess(snapshot, nowMs)

    /**
     * Labels must come from an independent trusted diagnostic process.
     * A caller or authenticated labeling pipeline is not provided here.
     */
    @Synchronized
    fun evaluateAndLearn(
        sequence: Long,
        snapshot: Sentinel.Snapshot,
        nowMs: Long,
        confirmed: AiCore.Diagnosis
    ): Boolean {
        val prediction = diagnostics.assess(snapshot, nowMs).estimate.diagnosis
        if (!diagnostics.recordIndependentDiagnosis(sequence, snapshot, nowMs, confirmed)) return false
        val predicted = prediction != AiCore.Diagnosis.UNKNOWN
        if (outcomes.size == WINDOW) outcomes.removeFirst()
        outcomes.addLast(Outcome(snapshot.observation.network, predicted, predicted && prediction == confirmed))
        return true
    }

    @Synchronized
    fun metrics(network: AiCore.Network? = null): Metrics {
        var labeled = 0
        var predictions = 0
        var correct = 0
        for (o in outcomes) {
            if (network != null && network != o.network) continue
            labeled++
            if (o.predicted) predictions++
            if (o.correct) correct++
        }
        return Metrics(labeled, predictions, correct)
    }

    @Synchronized
    fun reset() {
        diagnostics.reset()
        outcomes.clear()
    }

    companion object {
        const val WINDOW = 128
    }
}
