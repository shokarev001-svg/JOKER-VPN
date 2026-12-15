package com.v2ray.ang.joker.shield

/**
 * Experimental in-memory gate for scheduling one candidate verification.
 * Does not authorize switching, traffic, or native calls. The caller must
 * supply the signed configuration's authorized node set, trusted expiry
 * mapped to elapsed time, and current session/network identities.
 * Recheck at native execution: this lock cannot serialize Android shutdown.
 */
internal class RecoveryAttemptGate {
    data class Context(
        val session: Long, val network: Long, val configuration: Long,
        val activeNode: String, val authorizedNodes: Set<String>,
        val expiresAtMs: Long, val nowMs: Long,
        val wantsVpn: Boolean, val networkAvailable: Boolean, val lockdown: Boolean
    )
    class Ticket internal constructor(
        val candidate: String, val session: Long, val network: Long,
        val configuration: Long, val activeNode: String,
        val notBeforeMs: Long, val expiresAtMs: Long,
        val issuedAtMs: Long, val failures: Int,
        internal val authorizedNodes: Set<String>
    )
    private var pending: Ticket? = null

    private fun valid(c: Context): Boolean =
        c.wantsVpn && c.networkAvailable && c.lockdown &&
            c.session >= 0 && c.network >= 0 && c.configuration > 0 &&
            c.nowMs >= 0 && c.expiresAtMs > c.nowMs &&
            c.authorizedNodes.size in 2..32 && c.activeNode in c.authorizedNodes &&
            c.authorizedNodes.all { it.matches(Regex("[A-Za-z0-9_-]{1,48}")) }

    @Synchronized fun issue(decision: ShieldCoordinator.Decision, c: Context): Ticket? {
        if (pending != null || !valid(c) ||
            decision.action != ShieldCoordinator.Action.VERIFY_CANDIDATE) return null
        val candidate = decision.nodeId ?: return null
        if (candidate == c.activeNode || candidate !in c.authorizedNodes ||
            decision.failures !in 1..5 || decision.delayMs !in 1000..16500 ||
            c.nowMs > Long.MAX_VALUE - 30_000L) return null
        val due = c.nowMs + decision.delayMs
        val expires = minOf(c.expiresAtMs, c.nowMs + 30_000L)
        if (due >= expires) return null
        return Ticket(candidate, c.session, c.network, c.configuration, c.activeNode,
            due, expires, c.nowMs, decision.failures,
            java.util.Collections.unmodifiableSet(HashSet(c.authorizedNodes))).also { pending = it }
    }

    /** True at most once, only to permit candidate verification, never switching. */
    @Synchronized fun consume(ticket: Ticket, c: Context): Boolean {
        if (pending !== ticket) return false
        if (!valid(c) || c.session != ticket.session || c.network != ticket.network ||
            c.configuration != ticket.configuration || c.activeNode != ticket.activeNode ||
            c.authorizedNodes != ticket.authorizedNodes ||
            ticket.candidate !in c.authorizedNodes || c.nowMs >= ticket.expiresAtMs) {
            pending = null
            return false
        }
        if (c.nowMs < ticket.notBeforeMs) return false
        pending = null
        return true
    }

    @Synchronized fun cancel() { pending = null }
}
