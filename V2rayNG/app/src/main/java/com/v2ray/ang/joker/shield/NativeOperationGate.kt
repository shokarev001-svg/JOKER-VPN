package com.v2ray.ang.joker.shield

/**
 * Process-local admission policy for native core mutations.
 * A pending stop takes priority over new starts/reloads. No waiting or native
 * invocation occurs here. The caller must complete its exact ticket in finally.
 * Callers must recheck admission before subsequent native steps; an already
 * executing native operation cannot be interrupted by this gate.
 */
internal class NativeOperationGate {
    enum class Kind { START, RELOAD, STOP }
    class Ticket internal constructor(val kind: Kind)

    private var active: Ticket? = null
    private var pendingStop: Ticket? = null

    @Synchronized
    fun tryBegin(kind: Kind): Ticket? {
        if (kind == Kind.STOP || active != null || pendingStop != null) return null
        return Ticket(kind).also { active = it }
    }

    /** Coalesce duplicate stop requests; reserve before scheduling async work. */
    @Synchronized
    fun requestStop(): Ticket? {
        if (pendingStop != null || active?.kind == Kind.STOP) return null
        return Ticket(Kind.STOP).also { pendingStop = it }
    }

    /** A reserved stop invalidates continuation of an already admitted mutation. */
    @Synchronized
    fun mayContinue(ticket: Ticket): Boolean =
        active === ticket && ticket.kind != Kind.STOP && pendingStop == null

    /** Called by the stop worker only after the previous operation completes. */
    @Synchronized
    fun tryBeginStop(ticket: Ticket): Boolean {
        if (pendingStop !== ticket || active != null) return false
        active = ticket
        pendingStop = null
        return true
    }

    @Synchronized
    fun finish(ticket: Ticket): Boolean {
        if (active !== ticket) return false
        active = null
        return true
    }

    @Synchronized
    fun stopPendingOrActive(): Boolean =
        pendingStop != null || active?.kind == Kind.STOP
}
