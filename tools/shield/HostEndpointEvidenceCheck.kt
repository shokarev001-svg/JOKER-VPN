package com.v2ray.ang.joker.shield

import com.v2ray.ang.joker.shield.HostEndpointEvidence.Check.*
import com.v2ray.ang.joker.shield.HostEndpointEvidence.Finding.*

fun main() {
    var checks = 0
    fun verify(actual: HostEndpointEvidence.Finding,
               expected: HostEndpointEvidence.Finding) {
        check(actual == expected) { "expected=$expected actual=$actual" }
        checks++
    }
    val base = HostEndpointEvidence.Snapshot(
        HostEndpointEvidence.Network.CELLULAR, PASS, FAIL, PASS, FAIL,
        true, 100, 200)
    fun classify(s: HostEndpointEvidence.Snapshot = base, now: Long = 200) =
        HostEndpointEvidence.classify(s, now)

    // Reachable management path narrows the finding, but does not prove a VPN tunnel.
    verify(classify(), VPN_ENDPOINT_PATH_UNAVAILABLE)
    verify(classify(base.copy(hostManagement = FAIL)), HOST_OR_PATH_UNAVAILABLE)
    verify(classify(base.copy(hostManagement = NOT_RUN)), VPN_ENDPOINT_UNREACHABLE)
    verify(classify(base.copy(vpnEndpoint = PASS)), TUNNEL_UNAVAILABLE)
    verify(classify(base.copy(vpnEndpoint = PASS, tunnel = PASS)), HEALTHY)

    // Contradictory, missing, stale or cross-network evidence is never promoted.
    verify(classify(base.copy(tunnel = PASS)), INSUFFICIENT_EVIDENCE)
    verify(classify(base.copy(controlInternet = FAIL)), CONTROL_UNAVAILABLE)
    verify(classify(base.copy(controlInternet = NOT_RUN)), INSUFFICIENT_EVIDENCE)
    verify(classify(base.copy(vpnEndpoint = NOT_RUN)), INSUFFICIENT_EVIDENCE)
    verify(classify(base.copy(tunnel = NOT_RUN)), INSUFFICIENT_EVIDENCE)
    verify(classify(base.copy(sameNetworkEpoch = false)), INSUFFICIENT_EVIDENCE)
    verify(classify(base.copy(startedMs = -1)), INSUFFICIENT_EVIDENCE)
    verify(classify(base.copy(finishedMs = 50)), INSUFFICIENT_EVIDENCE)
    verify(classify(now = 199), INSUFFICIENT_EVIDENCE)
    verify(classify(now = 30_101), INSUFFICIENT_EVIDENCE)
    verify(classify(now = 30_100), VPN_ENDPOINT_PATH_UNAVAILABLE)

    // Wi-Fi and cellular are classified independently; no cross-network aggregation exists.
    verify(classify(base.copy(network = HostEndpointEvidence.Network.WIFI)),
        VPN_ENDPOINT_PATH_UNAVAILABLE)
    println("Host endpoint evidence: $checks checks passed")
}
