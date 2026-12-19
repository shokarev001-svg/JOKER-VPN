package com.v2ray.ang.joker.shield

import com.v2ray.ang.joker.shield.AiCore.Check.*
import com.v2ray.ang.joker.shield.AiCore.Network
import com.v2ray.ang.joker.shield.Sentinel.Finding.*
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

class SentinelTest {
    private val obs = AiCore.Observation(Network.CELLULAR, FAIL, PASS, FAIL)
    private val sample = Sentinel.Snapshot(obs, true, true, 100, 200)
    @Test fun rejectsStaleOrInvalidEvidence() {
        for (s in listOf(sample.copy(sameNetworkEpoch = false),
            sample.copy(startedMs = -1), sample.copy(finishedMs = 50),
            sample.copy(networkAvailable = null))) {
            assertEquals(INSUFFICIENT_EVIDENCE, Sentinel.inspect(s, 200))
        }
        assertEquals(INSUFFICIENT_EVIDENCE, Sentinel.inspect(sample, 199))
        assertEquals(INSUFFICIENT_EVIDENCE, Sentinel.inspect(sample, 30_101))
        assertEquals(ENDPOINT_UNREACHABLE, Sentinel.inspect(sample, 30_100))
    }

    @Test fun distinguishesObservedFailuresWithoutAssigningCause() {
        assertEquals(ENDPOINT_UNREACHABLE, Sentinel.inspect(sample, 200))
        assertEquals(TUNNEL_UNAVAILABLE, Sentinel.inspect(sample.copy(
            observation = obs.copy(endpoint = PASS)), 200))
        assertEquals(CONTROL_UNAVAILABLE, Sentinel.inspect(sample.copy(
            observation = obs.copy(control = FAIL)), 200))
        for (o in listOf(obs.copy(endpoint = NOT_RUN), obs.copy(control = NOT_RUN),
            obs.copy(tunnel = NOT_RUN))) {
            assertEquals(INSUFFICIENT_EVIDENCE, Sentinel.inspect(sample.copy(observation = o), 200))
        }
    }

    @Test fun validatesLocalNetworkEvidence() {
        val down = sample.copy(networkAvailable = false,
            observation = obs.copy(control = NOT_RUN))
        assertEquals(NETWORK_UNAVAILABLE, Sentinel.inspect(down, 200))
        assertEquals(INSUFFICIENT_EVIDENCE, Sentinel.inspect(sample.copy(networkAvailable = false), 200))
        assertEquals(HEALTHY, Sentinel.inspect(sample.copy(
            observation = obs.copy(endpoint = PASS, tunnel = PASS)), 200))
    }
}
