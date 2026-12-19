package com.v2ray.ang.joker.shield

/**
 * Passive integration of SENTINEL evidence with the experimental AI model.
 * A prediction is advisory, never a confirmed label or a recovery instruction.
 * The caller must independently establish the diagnosis and bind it to the
 * observation. No production caller, authentication or persistence is supplied.
 */
class HydraDiagnostics {
    private val learner = AiCore()
    private var lastAcceptedFinishMs = -1L

    data class Report(
        val finding: Sentinel.Finding,
        val estimate: AiCore.Estimate
    )

    @Synchronized
    fun assess(snapshot: Sentinel.Snapshot, nowMs: Long): Report {
        val finding = Sentinel.inspect(snapshot, nowMs)
        val estimate = if (eligible(snapshot, finding))
            learner.estimate(snapshot.observation)
        else AiCore.Estimate(AiCore.Diagnosis.UNKNOWN, 0, 0.0)
        return Report(finding, estimate)
    }

    /**
     * Only a trusted caller with independently verified evidence may invoke
     * this method. The label must not originate from assess() or Sentinel alone.
     * Compatibility checks reject obviously conflicting labels, but do not
     * authenticate the caller or prove causality.
     */
    @Synchronized
    fun recordIndependentDiagnosis(
        sequence: Long,
        snapshot: Sentinel.Snapshot,
        nowMs: Long,
        confirmed: AiCore.Diagnosis
    ): Boolean {
        val finding = Sentinel.inspect(snapshot, nowMs)
        if (!eligible(snapshot, finding)) return false
        if (confirmed == AiCore.Diagnosis.UNKNOWN) return false
        if ((finding == Sentinel.Finding.HEALTHY) != (confirmed == AiCore.Diagnosis.HEALTHY))
            return false
        if (snapshot.startedMs <= lastAcceptedFinishMs) return false
        val accepted = learner.learnConfirmed(sequence, snapshot.observation, confirmed)
        if (accepted) lastAcceptedFinishMs = snapshot.finishedMs
        return accepted
    }

    @Synchronized
    fun reset() {
        learner.reset()
        lastAcceptedFinishMs = -1L
    }

    private fun eligible(snapshot: Sentinel.Snapshot, finding: Sentinel.Finding): Boolean {
        if (finding !in setOf(Sentinel.Finding.HEALTHY,
                Sentinel.Finding.ENDPOINT_UNREACHABLE, Sentinel.Finding.TUNNEL_UNAVAILABLE,
                Sentinel.Finding.CONTROL_UNAVAILABLE)) return false
        val o = snapshot.observation
        return o.endpoint != AiCore.Check.NOT_RUN &&
            o.control != AiCore.Check.NOT_RUN && o.tunnel != AiCore.Check.NOT_RUN
    }
}
