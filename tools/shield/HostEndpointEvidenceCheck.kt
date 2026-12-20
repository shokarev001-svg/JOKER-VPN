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

    // Exhaustive truth table for all four three-state checks on each network type.
    val states = HostEndpointEvidence.Check.values()
    val endpointTunnelTable = mapOf(
        (PASS to PASS) to HEALTHY,
        (PASS to FAIL) to TUNNEL_UNAVAILABLE
    )
    val managementTable = mapOf(
        PASS to VPN_ENDPOINT_PATH_UNAVAILABLE,
        FAIL to HOST_OR_PATH_UNAVAILABLE,
        NOT_RUN to VPN_ENDPOINT_UNREACHABLE
    )
    for (network in HostEndpointEvidence.Network.values()) {
        for (management in states) for (endpoint in states) {
            for (control in states) for (tunnel in states) {
                val sample = base.copy(network = network, hostManagement = management,
                    vpnEndpoint = endpoint, controlInternet = control, tunnel = tunnel)
                val expected = when (control) {
                    NOT_RUN -> INSUFFICIENT_EVIDENCE
                    FAIL -> CONTROL_UNAVAILABLE
                    PASS -> if (endpoint == FAIL && tunnel == FAIL) {
                        managementTable.getValue(management)
                    } else {
                        endpointTunnelTable[endpoint to tunnel] ?: INSUFFICIENT_EVIDENCE
                    }
                }
                verify(classify(sample), expected)
                verify(classify(sample, now = 30_101), INSUFFICIENT_EVIDENCE)
                verify(classify(sample.copy(sameNetworkEpoch = false)), INSUFFICIENT_EVIDENCE)
                verify(classify(sample, now = 199), INSUFFICIENT_EVIDENCE)
            }
        }
    }
    println("Host endpoint evidence: $checks checks passed")
}
