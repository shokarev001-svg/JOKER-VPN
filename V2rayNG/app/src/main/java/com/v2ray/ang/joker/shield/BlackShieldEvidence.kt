package com.v2ray.ang.joker.shield

/**
 * BLACK SHIELD V1: advisory evidence gate for a single local diagnostic session.
 * Never infers censorship, changes routes, starts a probe or controls a VPN.
 * Requires fresh, non-overlapping observations on the same network epoch.
 */
object BlackShieldEvidence {
    enum class Status { UNKNOWN, HEALTHY, NETWORK_FAILURE, ENDPOINT_FAILURE,
        TUNNEL_FAILURE, CONTROL_FAILURE, INCONSISTENT }

    data class Sample(val epoch: Long, val snapshot: Sentinel.Snapshot)

    fun assess(first: Sample, second: Sample, nowMs: Long): Status {
        if (first.epoch < 0 || first.epoch != second.epoch ||
            first.snapshot.observation.network != second.snapshot.observation.network ||
            second.snapshot.startedMs <= first.snapshot.finishedMs) return Status.UNKNOWN
        fun inspect(sample: Sample): Status {
            val s = sample.snapshot
            val finding = Sentinel.inspect(s, nowMs)
            if (finding == Sentinel.Finding.INSUFFICIENT_EVIDENCE) return Status.UNKNOWN
            val o = s.observation
            // Do not promote internally conflicting evidence to healthy.
            if (o.tunnel == AiCore.Check.PASS &&
                (o.endpoint != AiCore.Check.PASS || o.control != AiCore.Check.PASS))
                return Status.INCONSISTENT
            return when (finding) {
                Sentinel.Finding.HEALTHY -> Status.HEALTHY
                Sentinel.Finding.NETWORK_UNAVAILABLE -> Status.NETWORK_FAILURE
                Sentinel.Finding.ENDPOINT_UNREACHABLE -> Status.ENDPOINT_FAILURE
                Sentinel.Finding.TUNNEL_UNAVAILABLE -> Status.TUNNEL_FAILURE
                Sentinel.Finding.CONTROL_UNAVAILABLE -> Status.CONTROL_FAILURE
                Sentinel.Finding.INSUFFICIENT_EVIDENCE -> Status.UNKNOWN
            }
        }
        val a = inspect(first)
        val b = inspect(second)
        if (a == Status.UNKNOWN || b == Status.UNKNOWN) return Status.UNKNOWN
        return if (a == b) a else Status.INCONSISTENT
    }
}
