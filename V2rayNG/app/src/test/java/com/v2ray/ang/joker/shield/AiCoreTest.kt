package com.v2ray.ang.joker.shield

import com.v2ray.ang.joker.shield.AiCore.Check.*
import com.v2ray.ang.joker.shield.AiCore.Diagnosis
import com.v2ray.ang.joker.shield.AiCore.Network
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class AiCoreTest {
    private val observation = AiCore.Observation(Network.CELLULAR, FAIL, PASS, FAIL)
    private val wifi = observation.copy(network = Network.WIFI)
    private val healthy = observation.copy(endpoint = PASS, tunnel = PASS)

    @Test fun abstainsWithoutSufficientEvidence() {
        val model = AiCore()
        assertEquals(Diagnosis.UNKNOWN, model.estimate(observation).diagnosis)
        repeat(11) { assertTrue(model.learnConfirmed(it.toLong(), observation, Diagnosis.PATH)) }
        assertEquals(Diagnosis.UNKNOWN, model.estimate(observation).diagnosis)
        assertTrue(model.learnConfirmed(11, observation, Diagnosis.PATH))
        assertEquals(AiCore.Estimate(Diagnosis.PATH, 12, 1.0), model.estimate(observation))
    }

    @Test fun doesNotMixNetworkContexts() {
        val model = AiCore()
        repeat(12) { assertTrue(model.learnConfirmed(it.toLong(), observation, Diagnosis.PATH)) }
        repeat(12) { assertTrue(model.learnConfirmed(12L + it, wifi, Diagnosis.SERVER)) }
        assertEquals(Diagnosis.PATH, model.estimate(observation).diagnosis)
        assertEquals(Diagnosis.SERVER, model.estimate(wifi).diagnosis)
        assertEquals(Diagnosis.UNKNOWN, model.estimate(healthy).diagnosis)
    }

    @Test fun rejectsAmbiguousEvidence() {
        val model = AiCore()
        repeat(20) {
            val label = if (it % 2 == 0) Diagnosis.APP else Diagnosis.SERVER
            assertTrue(model.learnConfirmed(it.toLong(), observation, label))
        }
        assertEquals(AiCore.Estimate(Diagnosis.UNKNOWN, 20, 0.5), model.estimate(observation))
    }

    @Test fun rejectsReplayUnknownAndIncompleteSamples() {
        val model = AiCore()
        assertFalse(model.learnConfirmed(-1, observation, Diagnosis.PATH))
        assertFalse(model.learnConfirmed(0, observation, Diagnosis.UNKNOWN))
        assertFalse(model.learnConfirmed(0, observation, Diagnosis.PATH))
        assertFalse(model.learnConfirmed(1, observation.copy(control = NOT_RUN), Diagnosis.PATH))
        assertFalse(model.learnConfirmed(2, observation, Diagnosis.HEALTHY))
        assertFalse(model.learnConfirmed(3, healthy, Diagnosis.APP))
        assertTrue(model.learnConfirmed(4, healthy, Diagnosis.HEALTHY))
        assertFalse(model.learnConfirmed(4, healthy, Diagnosis.HEALTHY))
        assertFalse(model.learnConfirmed(2, healthy, Diagnosis.HEALTHY))
        assertEquals(1, model.estimate(healthy).samples)
        assertEquals(0, model.estimate(observation).samples)
    }

    @Test fun adaptsWhenOldEvidenceLeavesBoundedWindow() {
        val model = AiCore()
        repeat(128) { assertTrue(model.learnConfirmed(it.toLong(), observation, Diagnosis.PATH)) }
        repeat(128) { assertTrue(model.learnConfirmed(128L + it, observation, Diagnosis.APP)) }
        assertEquals(AiCore.Estimate(Diagnosis.APP, 128, 1.0), model.estimate(observation))
    }

    @Test fun predictionsDoNotTrainAndResetClearsEvidence() {
        val model = AiCore()
        repeat(100) { model.estimate(observation) }
        assertEquals(0, model.estimate(observation).samples)
        repeat(12) { model.learnConfirmed(it.toLong(), healthy, Diagnosis.HEALTHY) }
        assertEquals(Diagnosis.HEALTHY, model.estimate(healthy).diagnosis)
        model.reset()
        assertEquals(0, model.estimate(healthy).samples)
        assertTrue(model.learnConfirmed(0, healthy, Diagnosis.HEALTHY))
    }
}
