package com.v2ray.ang.joker.shield

import com.v2ray.ang.joker.shield.AiCore.Check.*
import com.v2ray.ang.joker.shield.AiCore.Diagnosis
import com.v2ray.ang.joker.shield.AiCore.Network
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class HydraDiagnosticsTest {
    private val observation = AiCore.Observation(Network.CELLULAR, FAIL, PASS, FAIL)
    private val snapshot = Sentinel.Snapshot(observation, true, true, 100, 200)

    @Test fun assessmentNeverTrains() {
        val diagnostics = HydraDiagnostics()
        repeat(100) {
            val report = diagnostics.assess(snapshot, 200)
            assertEquals(Sentinel.Finding.ENDPOINT_UNREACHABLE, report.finding)
            assertEquals(Diagnosis.UNKNOWN, report.estimate.diagnosis)
            assertEquals(0, report.estimate.samples)
        }
    }

    @Test fun independentLabelsTrainAndReplayIsRejected() {
        val diagnostics = HydraDiagnostics()
        repeat(12) { i ->
            val s = snapshot.copy(startedMs = 100L + i * 1000, finishedMs = 200L + i * 1000)
            assertTrue(diagnostics.recordIndependentDiagnosis(i.toLong(), s, s.finishedMs, Diagnosis.SERVER))
            assertFalse(diagnostics.recordIndependentDiagnosis(i.toLong(), s, s.finishedMs, Diagnosis.SERVER))
        }
        val fresh = snapshot.copy(startedMs = 13000, finishedMs = 13100)
        assertEquals(Diagnosis.SERVER, diagnostics.assess(fresh, 13100).estimate.diagnosis)
        diagnostics.reset()
        assertEquals(Diagnosis.UNKNOWN, diagnostics.assess(fresh, 13100).estimate.diagnosis)
    }

    @Test fun staleAndContradictoryEvidenceCannotTrain() {
        val diagnostics = HydraDiagnostics()
        assertFalse(diagnostics.recordIndependentDiagnosis(0, snapshot, 30101, Diagnosis.SERVER))
        assertFalse(diagnostics.recordIndependentDiagnosis(1, snapshot, 200, Diagnosis.HEALTHY))
        assertFalse(diagnostics.recordIndependentDiagnosis(2, snapshot, 200, Diagnosis.UNKNOWN))
        assertFalse(diagnostics.recordIndependentDiagnosis(3, snapshot.copy(sameNetworkEpoch = false), 200, Diagnosis.SERVER))
        assertFalse(diagnostics.recordIndependentDiagnosis(4, snapshot.copy(
            observation = observation.copy(control = NOT_RUN)), 200, Diagnosis.SERVER))
        assertEquals(0, diagnostics.assess(snapshot, 200).estimate.samples)
    }

    @Test fun overlappingWindowsCannotInflateSampleCount() {
        val diagnostics = HydraDiagnostics()
        assertTrue(diagnostics.recordIndependentDiagnosis(0, snapshot, 200, Diagnosis.SERVER))
        assertFalse(diagnostics.recordIndependentDiagnosis(1, snapshot, 200, Diagnosis.SERVER))
        val overlapping = snapshot.copy(startedMs = 150, finishedMs = 250)
        assertFalse(diagnostics.recordIndependentDiagnosis(2, overlapping, 250, Diagnosis.SERVER))
        val distinct = snapshot.copy(startedMs = 201, finishedMs = 300)
        assertTrue(diagnostics.recordIndependentDiagnosis(3, distinct, 300, Diagnosis.SERVER))
        assertEquals(2, diagnostics.assess(distinct, 300).estimate.samples)
    }

    @Test fun oldEvidenceCannotProduceAdvisoryEstimate() {
        val diagnostics = HydraDiagnostics()
        repeat(12) { i ->
            val s = snapshot.copy(startedMs = 100L + i * 1000, finishedMs = 200L + i * 1000)
            assertTrue(diagnostics.recordIndependentDiagnosis(i.toLong(), s, s.finishedMs, Diagnosis.SERVER))
        }
        val old = diagnostics.assess(snapshot, 50000)
        assertEquals(Sentinel.Finding.INSUFFICIENT_EVIDENCE, old.finding)
        assertEquals(Diagnosis.UNKNOWN, old.estimate.diagnosis)
        assertEquals(0, old.estimate.samples)
    }
}
