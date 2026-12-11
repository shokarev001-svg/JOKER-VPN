package com.v2ray.ang.joker.shield

/**
 * Observe-only bridge for the legacy VPN lifecycle. Core startup is not
 * authenticated tunnel evidence. Never enables lockdown or changes routing.
 */
object ShieldLifecycleObserver {
    enum class Event { CORE_STARTED, START_FAILED, STOPPED, REVOKED, DESTROYED, RELOAD_STARTED, RELOAD_SUCCEEDED, RELOAD_FAILED, CORE_PROBE_OK, CORE_PROBE_FAILED, NETWORK_CHANGED, NETWORK_LOST }
    enum class Lockdown { ENABLED, DISABLED, UNKNOWN }

    /**
     * OS policy observation only. Unknown or contradictory readings cannot
     * confirm lockdown. The OS, not this classifier, blocks non-VPN traffic.
     */
    fun classifyLockdown(alwaysOn: Boolean?, lockdown: Boolean?): Lockdown =
        when {
            alwaysOn == true && lockdown == true -> Lockdown.ENABLED
            alwaysOn == null || lockdown == null -> Lockdown.UNKNOWN
            alwaysOn == false && lockdown == true -> Lockdown.UNKNOWN
            else -> Lockdown.DISABLED
        }

    private val journal = ShieldHealthJournal()

    fun recordDiagnostic(event: Event, lockdown: Lockdown, elapsedMs: Long): String =
        diagnostic(event, lockdown) + " " + journal.record(event, elapsedMs).diagnostic()

    fun diagnostic(event: Event, lockdown: Lockdown): String =
        "GLOBAL_SHIELD observe_only event=${event.name} lockdown=${lockdown.name} tunnel=UNVERIFIED"
}

/** A probe is valid only for the lifecycle/network epoch in which it started. */
internal class ProbeEpoch {
    private val generation = java.util.concurrent.atomic.AtomicLong(0)
    fun capture(): Long = generation.get()
    fun invalidate() { generation.incrementAndGet() }
    fun isCurrent(token: Long): Boolean = generation.get() == token
}

/** Prevent overlapping reload attempts; does not serialize native service shutdown. */
internal class ReloadGate {
    private val active = java.util.concurrent.atomic.AtomicBoolean(false)
    fun tryAcquire(): Boolean = active.compareAndSet(false, true)
    fun isActive(): Boolean = active.get()
    fun release() { active.set(false) }
}

/** Bounded, process-local summary of observed events, not a tunnel health proof. */
internal class ShieldHealthJournal {
    private data class Entry(val event: ShieldLifecycleObserver.Event, val atMs: Long)
    data class Summary(val networkLosses: Int, val reloadFailures: Int, val probeFailures: Int,
                       val observedEvents: Int, val truncated: Boolean) {
        fun diagnostic(): String = "window=60s events=$observedEvents network_losses=$networkLosses reload_failures=$reloadFailures probe_failures=$probeFailures truncated=$truncated"
    }
    private val events = java.util.ArrayDeque<Entry>()
    private var lastTime = -1L
    private var droppedAt = -1L
    @Synchronized fun record(event: ShieldLifecycleObserver.Event, elapsedMs: Long): Summary {
        if (elapsedMs < 0 || elapsedMs < lastTime) {
            events.clear()
            lastTime = -1L
            droppedAt = -1L
            return Summary(0, 0, 0, 0, true)
        }
        lastTime = elapsedMs
        while (events.isNotEmpty() && elapsedMs - events.first.atMs >= 60_000L)
            events.removeFirst()
        if (events.size >= 64) droppedAt = events.removeFirst().atMs
        events.addLast(Entry(event, elapsedMs))
        return Summary(
            events.count { it.event == ShieldLifecycleObserver.Event.NETWORK_LOST },
            events.count { it.event == ShieldLifecycleObserver.Event.RELOAD_FAILED },
            events.count { it.event == ShieldLifecycleObserver.Event.CORE_PROBE_FAILED },
            events.size, droppedAt >= 0 && elapsedMs - droppedAt < 60_000L
        )
    }
}
