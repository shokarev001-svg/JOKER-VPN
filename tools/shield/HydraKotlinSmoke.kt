package com.v2ray.ang.joker.shield

/**
 * Dependency-free smoke test of the real Kotlin classes.
 * Run with tools/shield/check_hydra_kotlin.sh.
 * All observations and labels are synthetic, not real network measurements.
 */
fun main() {
    var checks = 0
    fun verify(condition: Boolean, message: String) {
        check(condition) { message }
        checks++
    }
    fun sample(i: Int, network: AiCore.Network = AiCore.Network.CELLULAR): Sentinel.Snapshot {
        val start = i * 1000L
        return Sentinel.Snapshot(AiCore.Observation(network, AiCore.Check.FAIL,
            AiCore.Check.PASS, AiCore.Check.FAIL), true, true, start, start + 100)
    }
    val model = HydraEvaluation()
    fun feed(i: Int, label: AiCore.Diagnosis, network: AiCore.Network = AiCore.Network.CELLULAR): Boolean {
        val s = sample(i, network)
        return model.evaluateAndLearn(i.toLong(), s, s.finishedMs, label)
    }
    val s = sample(0)
    verify(model.assess(s, 100).estimate.diagnosis == AiCore.Diagnosis.UNKNOWN, "cold start")
    repeat(12) { verify(feed(it, AiCore.Diagnosis.SERVER), "training sample $it") }
    verify(model.metrics() == HydraEvaluation.Metrics(12, 0, 0), "score before training")
    verify(feed(12, AiCore.Diagnosis.SERVER), "first correct prediction")
    verify(feed(13, AiCore.Diagnosis.APP), "first incorrect prediction")
    verify(model.metrics() == HydraEvaluation.Metrics(14, 2, 1), "accuracy accounting")
    verify(!feed(13, AiCore.Diagnosis.APP), "sequence replay")
    verify(!model.evaluateAndLearn(14, sample(13), 13100, AiCore.Diagnosis.APP), "overlapping replay")
    verify(!model.evaluateAndLearn(15, sample(15), 60000, AiCore.Diagnosis.SERVER), "stale evidence")
    verify(model.assess(sample(16, AiCore.Network.WIFI), 16100).estimate.samples == 0, "network isolation")
    verify(model.metrics(AiCore.Network.WIFI).labeled == 0, "network metric isolation")
    model.reset()
    verify(model.metrics().labeled == 0, "reset")
    repeat(140) { verify(feed(it, AiCore.Diagnosis.SERVER), "bounded history sample $it") }
    verify(model.metrics() == HydraEvaluation.Metrics(128, 128, 128), "bounded history")
    println("HYDRA Kotlin smoke: $checks checks passed")
}
