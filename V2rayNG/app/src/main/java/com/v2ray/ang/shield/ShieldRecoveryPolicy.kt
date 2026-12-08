package com.v2ray.ang.shield

/**
 * Pure recovery policy. Caller must serialize events, supply monotonic time and
 * independently verify subscription and authenticated tunnel health.
 * No network I/O, credentials, endpoint selection or Android side effects.
 */
class ShieldRecoveryPolicy {
    enum class State { STOPPED, VERIFYING, CONNECTED, BACKOFF, EXHAUSTED, UNAUTHORIZED }
    data class Snapshot(val state: State, val attempts: Int, val retryAtMs: Long? = null)
    var snapshot = Snapshot(State.STOPPED, 0)
        private set

    fun start(authorized: Boolean): Snapshot =
        set(if (authorized) Snapshot(State.VERIFYING, 0) else Snapshot(State.UNAUTHORIZED, 0))

    fun disconnect(): Snapshot = set(Snapshot(State.STOPPED, 0))

    fun revoke(): Snapshot = set(Snapshot(State.UNAUTHORIZED, 0))

    fun verified(authorized: Boolean): Snapshot {
        if (!authorized) return revoke()
        if (snapshot.state != State.VERIFYING) return snapshot
        return set(Snapshot(State.CONNECTED, 0))
    }

    fun failed(nowMs: Long, authorized: Boolean): Snapshot {
        require(nowMs >= 0)
        if (!authorized) return revoke()
        if (snapshot.state != State.VERIFYING && snapshot.state != State.CONNECTED) return snapshot
        val attempt = snapshot.attempts + 1
        if (attempt > DELAYS_MS.size) return set(Snapshot(State.EXHAUSTED, snapshot.attempts))
        val delay = DELAYS_MS[attempt - 1]
        val deadline = nowMs.coerceAtMost(Long.MAX_VALUE - delay) + delay
        return set(Snapshot(State.BACKOFF, attempt, deadline))
    }

    fun tick(nowMs: Long, authorized: Boolean): Snapshot {
        require(nowMs >= 0)
        if (!authorized) return revoke()
        if (snapshot.state == State.BACKOFF && nowMs >= requireNotNull(snapshot.retryAtMs)) {
            return set(Snapshot(State.VERIFYING, snapshot.attempts))
        }
        return snapshot
    }

    private fun set(value: Snapshot): Snapshot {
        snapshot = value
        return value
    }

    private companion object {
        val DELAYS_MS = longArrayOf(2_000, 5_000, 15_000)
    }
}
