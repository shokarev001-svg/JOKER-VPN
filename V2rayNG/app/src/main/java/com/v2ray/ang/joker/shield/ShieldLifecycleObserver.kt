package com.v2ray.ang.joker.shield

/**
 * Observe-only bridge for the legacy VPN lifecycle. Core startup is not
 * authenticated tunnel evidence. Never enables lockdown or changes routing.
 */
object ShieldLifecycleObserver {
    enum class Event { CORE_STARTED, START_FAILED, STOPPED, REVOKED, DESTROYED, RELOAD_STARTED, RELOAD_SUCCEEDED, RELOAD_FAILED, CORE_PROBE_OK, CORE_PROBE_FAILED, NETWORK_CHANGED, NETWORK_LOST }
    enum class Lockdown { ENABLED, DISABLED, UNKNOWN }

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
