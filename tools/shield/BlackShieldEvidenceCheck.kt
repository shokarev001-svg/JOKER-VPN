package com.v2ray.ang.joker.shield

import com.v2ray.ang.joker.shield.AiCore.Check.*
import com.v2ray.ang.joker.shield.BlackShieldEvidence.Status.*

fun main() {
    var checks = 0
    fun sample(start: Long, endpoint: AiCore.Check = FAIL,
               control: AiCore.Check = PASS, tunnel: AiCore.Check = FAIL,
               network: AiCore.Network = AiCore.Network.WIFI,
               epoch: Long = 1, available: Boolean? = true,
               sameEpoch: Boolean = true) = BlackShieldEvidence.Sample(epoch,
        Sentinel.Snapshot(AiCore.Observation(network, endpoint, control, tunnel),
            available, sameEpoch, start, start + 100))
    fun verify(a: BlackShieldEvidence.Sample, b: BlackShieldEvidence.Sample,
               expected: BlackShieldEvidence.Status, now: Long = 400) {
        check(BlackShieldEvidence.assess(a, b, now) == expected) { "expected=$expected" }
        checks++
    }
    verify(sample(0), sample(200), ENDPOINT_FAILURE)
    verify(sample(0, endpoint = PASS), sample(200, endpoint = PASS), TUNNEL_FAILURE)
    verify(sample(0, PASS, PASS, PASS), sample(200, PASS, PASS, PASS), HEALTHY)
    verify(sample(0, control = FAIL), sample(200, control = FAIL), CONTROL_FAILURE)
    verify(sample(0, control = FAIL, available = false),
           sample(200, control = FAIL, available = false), NETWORK_FAILURE)
    verify(sample(0), sample(200, endpoint = PASS), INCONSISTENT)
    verify(sample(0, tunnel = PASS), sample(200, tunnel = PASS), INCONSISTENT)
    verify(sample(0, endpoint = NOT_RUN), sample(200), UNKNOWN)
    verify(sample(0), sample(200, network = AiCore.Network.CELLULAR), UNKNOWN)
    verify(sample(0), sample(200, epoch = 2), UNKNOWN)
    verify(sample(0), sample(200, sameEpoch = false), UNKNOWN)
    verify(sample(0), sample(100), UNKNOWN)
    verify(sample(0), sample(0), UNKNOWN)
    verify(sample(0), sample(200), UNKNOWN, now = 299)
    verify(sample(0), sample(200), UNKNOWN, now = 30001)
    verify(sample(0), sample(200), ENDPOINT_FAILURE, now = 30000)
    verify(sample(0, available = null), sample(200), UNKNOWN)
    verify(sample(0, epoch = -1), sample(200, epoch = -1), UNKNOWN)
    verify(sample(-1), sample(200), UNKNOWN)
    println("BLACK SHIELD evidence: $checks checks passed")
}
