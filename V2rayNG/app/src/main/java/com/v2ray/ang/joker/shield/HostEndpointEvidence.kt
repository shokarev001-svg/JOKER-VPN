package com.v2ray.ang.joker.shield

/**
 * Advisory-only classification of one bounded, same-network observation.
 * Management reachability (for example SSH) is never treated as proof that the
 * VPN endpoint or tunnel works. The classifier performs no I/O or recovery.
 */
object HostEndpointEvidence {
    enum class Check { PASS, FAIL, NOT_RUN }
    enum class Network { WIFI, CELLULAR, OTHER }
    enum class Finding {
        HEALTHY,
        CONTROL_UNAVAILABLE,
        VPN_ENDPOINT_PATH_UNAVAILABLE,
        HOST_OR_PATH_UNAVAILABLE,
        VPN_ENDPOINT_UNREACHABLE,
        TUNNEL_UNAVAILABLE,
        INSUFFICIENT_EVIDENCE
    }

    data class Snapshot(
        val network: Network,
        val hostManagement: Check,
        val vpnEndpoint: Check,
        val controlInternet: Check,
        val tunnel: Check,
        val sameNetworkEpoch: Boolean,
        val startedMs: Long,
        val finishedMs: Long
    )

    fun classify(snapshot: Snapshot, nowMs: Long): Finding {
        val s = snapshot
        if (!s.sameNetworkEpoch || s.startedMs < 0 || s.finishedMs < s.startedMs ||
            nowMs < s.finishedMs || nowMs - s.startedMs > MAX_AGE_MS)
            return Finding.INSUFFICIENT_EVIDENCE

        if (s.controlInternet == Check.NOT_RUN) return Finding.INSUFFICIENT_EVIDENCE
        if (s.controlInternet == Check.FAIL) return Finding.CONTROL_UNAVAILABLE

        if (s.tunnel == Check.PASS) {
            return if (s.vpnEndpoint == Check.PASS) Finding.HEALTHY
            else Finding.INSUFFICIENT_EVIDENCE
        }
        if (s.tunnel == Check.NOT_RUN || s.vpnEndpoint == Check.NOT_RUN)
            return Finding.INSUFFICIENT_EVIDENCE

        if (s.vpnEndpoint == Check.PASS) return Finding.TUNNEL_UNAVAILABLE
        return when (s.hostManagement) {
            Check.PASS -> Finding.VPN_ENDPOINT_PATH_UNAVAILABLE
            Check.FAIL -> Finding.HOST_OR_PATH_UNAVAILABLE
            Check.NOT_RUN -> Finding.VPN_ENDPOINT_UNREACHABLE
        }
    }

    const val MAX_AGE_MS = 30_000L
}
