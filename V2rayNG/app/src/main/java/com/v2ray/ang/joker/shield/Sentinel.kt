package com.v2ray.ang.joker.shield

/**
 * Offline diagnostic evidence validator. No network I/O, routing, user data
 * or automatic recovery decisions. Observations are not proof of censorship.
 */
object Sentinel {
    enum class Finding { HEALTHY, NETWORK_UNAVAILABLE, ENDPOINT_UNREACHABLE,
        TUNNEL_UNAVAILABLE, CONTROL_UNAVAILABLE, INSUFFICIENT_EVIDENCE }

    data class Snapshot(
        val observation: AiCore.Observation,
        val networkAvailable: Boolean?,
        val sameNetworkEpoch: Boolean,
        val startedMs: Long,
        val finishedMs: Long
    )

    fun inspect(snapshot: Snapshot, nowMs: Long): Finding {
        val s = snapshot
        if (!s.sameNetworkEpoch || s.startedMs < 0 || s.finishedMs < s.startedMs ||
            nowMs < s.finishedMs || nowMs - s.startedMs > MAX_AGE_MS)
            return Finding.INSUFFICIENT_EVIDENCE
        val o = s.observation
        val pass = AiCore.Check.PASS
        val fail = AiCore.Check.FAIL
        if (s.networkAvailable == null) return Finding.INSUFFICIENT_EVIDENCE
        if (!s.networkAvailable) {
            return if (o.endpoint == pass || o.control == pass || o.tunnel == pass)
                Finding.INSUFFICIENT_EVIDENCE else Finding.NETWORK_UNAVAILABLE
        }
        if (o.tunnel == pass) return Finding.HEALTHY
        if (o.control == fail) return Finding.CONTROL_UNAVAILABLE
        if (o.control != pass || o.tunnel != fail) return Finding.INSUFFICIENT_EVIDENCE
        return when (o.endpoint) {
            fail -> Finding.ENDPOINT_UNREACHABLE
            pass -> Finding.TUNNEL_UNAVAILABLE
            else -> Finding.INSUFFICIENT_EVIDENCE
        }
    }

    const val MAX_AGE_MS = 30_000L
}
