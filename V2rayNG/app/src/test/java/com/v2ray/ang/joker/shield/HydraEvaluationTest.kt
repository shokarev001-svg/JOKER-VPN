package com.v2ray.ang.joker.shield

import com.v2ray.ang.joker.shield.AiCore.Check.*
import com.v2ray.ang.joker.shield.AiCore.Diagnosis
import com.v2ray.ang.joker.shield.AiCore.Network
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class HydraEvaluationTest {
    private fun sample(i: Int, network: Network = Network.CELLULAR): Sentinel.Snapshot {
        val start = 1000L * i
        return Sentinel.Snapshot(AiCore.Observation(network, FAIL, PASS, FAIL),
            true, true, start, start + 100)
    }
    private fun feed(model: HydraEvaluation, i: Int, label: Diagnosis, network: Network = Network.CELLULAR): Boolean {
        val s = sample(i, network)
        return model.evaluateAndLearn(i.toLong(), s, s.finishedMs, label)
    }

    @Test fun scoringPrecedesTrainingAndMeasuresAbstention() {
        val model = HydraEvaluation()
        assertNull(model.metrics().coverage)
        repeat(12) { assertTrue(feed(model, it, Diagnosis.SERVER)) }
        assertEquals(HydraEvaluation.Metrics(12, 0, 0), model.metrics())
        assertNull(model.metrics().accuracy)
        assertTrue(feed(model, 12, Diagnosis.SERVER))
        assertTrue(feed(model, 13, Diagnosis.APP))
        assertEquals(HydraEvaluation.Metrics(14, 2, 1), model.metrics())
        assertEquals(0.5, model.metrics().accuracy)
    }

    @Test fun rejectedExamplesDoNotAffectMetrics() {
        val model = HydraEvaluation()
        assertTrue(feed(model, 0, Diagnosis.SERVER))
        assertFalse(feed(model, 0, Diagnosis.SERVER))
        assertFalse(feed(model, 1, Diagnosis.HEALTHY))
        assertFalse(feed(model, 2, Diagnosis.UNKNOWN))
        val stale = sample(3)
        assertFalse(model.evaluateAndLearn(3, stale, stale.finishedMs + 40000, Diagnosis.SERVER))
        assertEquals(HydraEvaluation.Metrics(1, 0, 0), model.metrics())
    }

    @Test fun networkMetricsAreSeparateAndResettable() {
        val model = HydraEvaluation()
        repeat(13) { assertTrue(feed(model, it, Diagnosis.SERVER)) }
        repeat(13) { assertTrue(feed(model, 13 + it, Diagnosis.APP, Network.WIFI)) }
        assertEquals(HydraEvaluation.Metrics(13, 1, 1), model.metrics(Network.CELLULAR))
        assertEquals(HydraEvaluation.Metrics(13, 1, 1), model.metrics(Network.WIFI))
        assertEquals(HydraEvaluation.Metrics(0, 0, 0), model.metrics(Network.OTHER))
        model.reset()
        assertEquals(HydraEvaluation.Metrics(0, 0, 0), model.metrics())
        assertTrue(feed(model, 0, Diagnosis.SERVER))
    }

    @Test fun evaluationHistoryIsBounded() {
        val model = HydraEvaluation()
        repeat(140) { assertTrue(feed(model, it, Diagnosis.SERVER)) }
        assertEquals(HydraEvaluation.Metrics(128, 128, 128), model.metrics())
    }
}
