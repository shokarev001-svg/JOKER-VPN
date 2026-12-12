package com.v2ray.ang.joker.shield

import java.security.GeneralSecurityException

/**
 * Experimental admission for candidate verification, not a VPN switch.
 * Caller must provide independently trusted current version/scope/time,
 * session and network identity, elapsed expiry and authenticated diagnosis.
 * A successful result is only signed profile bytes, not a verified tunnel.
 * Caller must serialize and revalidate at any later native execution.
 */
internal class SignedRecoveryAdmission {
    private val gate = RecoveryAttemptGate()
    private var pending: RecoveryAttemptGate.Ticket? = null
    private var boundRoster: SignedReserveRoster? = null
    private var issuedTrustedNow: Long = 0

    private fun matches(roster: SignedReserveRoster, context: RecoveryAttemptGate.Context): Boolean =
        roster.version == context.configuration && roster.nodes().keys == context.authorizedNodes

    @Synchronized fun issue(
        decision: ShieldCoordinator.Decision, context: RecoveryAttemptGate.Context,
        roster: SignedReserveRoster, scope: String, trustedNow: Long, profile: ByteArray
    ): RecoveryAttemptGate.Ticket? {
        if (pending != null || !matches(roster, context)) return null
        val node = decision.nodeId ?: return null
        try {
            roster.verifyProfile(node, profile, context.configuration, trustedNow, scope).fill(0)
        } catch (_: GeneralSecurityException) { return null }
        val ticket = gate.issue(decision, context) ?: return null
        pending = ticket
        boundRoster = roster
        issuedTrustedNow = trustedNow
        return ticket
    }

    /** Reject and discard current ticket on any failed use, including early use. */
    @Synchronized fun consume(
        ticket: RecoveryAttemptGate.Ticket, context: RecoveryAttemptGate.Context,
        roster: SignedReserveRoster, scope: String, trustedNow: Long, profile: ByteArray
    ): ByteArray? {
        if (pending !== ticket) return null
        val sameRoster = boundRoster === roster
        val timeNotReversed = trustedNow >= issuedTrustedNow
        pending = null
        boundRoster = null
        issuedTrustedNow = 0
        if (!sameRoster || !timeNotReversed || !matches(roster, context) || !gate.consume(ticket, context)) {
            gate.cancel()
            return null
        }
        return try {
            roster.verifyProfile(ticket.candidate, profile, context.configuration, trustedNow, scope)
        } catch (_: GeneralSecurityException) { null }
    }

    @Synchronized fun cancel() {
        pending = null
        boundRoster = null
        issuedTrustedNow = 0
        gate.cancel()
    }
}
