package com.v2ray.ang.joker.shield

/**
 * Experimental verification-only bridge. Re-evaluates diagnosis before use
 * of a signed admission ticket. Inputs must be current and independently
 * authenticated by the caller. No I/O, native execution or route changes.
 */
internal class RecoveryDecisionBridge {
    private val admission = SignedRecoveryAdmission()
    private val results = CandidateVerificationResultGate()
    private var activeTrial: CandidateVerificationResultGate.Trial? = null
    private var activeRoster: SignedReserveRoster? = null
    private var trialTrustedNow: Long = 0

    class Verification internal constructor(val trial: CandidateVerificationResultGate.Trial, val profile: ByteArray)
    private var pending: RecoveryAttemptGate.Ticket? = null

    private fun decision(
        input: ShieldCoordinator.Input, diagnosis: AdaptiveEvidence.Input,
        context: RecoveryAttemptGate.Context
    ): ShieldCoordinator.Decision? {
        val s = input.safety
        if (input.currentId != context.activeNode ||
            s.sessionGeneration != context.session || s.networkGeneration != context.network ||
            s.nowMs != context.nowMs || s.userWantsVpn != context.wantsVpn ||
            s.networkAvailable != context.networkAvailable ||
            s.osLockdownConfirmed != context.lockdown ||
            !s.configurationValid || input.nodes.any { it.id !in context.authorizedNodes })
            return null
        return try {
            ShieldCoordinator.decideWithDiagnosis(input, diagnosis, context.configuration)
                .takeIf { it.action == ShieldCoordinator.Action.VERIFY_CANDIDATE }
        } catch (_: IllegalArgumentException) { null }
    }

    @Synchronized fun issue(
        input: ShieldCoordinator.Input, diagnosis: AdaptiveEvidence.Input,
        context: RecoveryAttemptGate.Context, roster: SignedReserveRoster,
        scope: String, trustedNow: Long, profile: ByteArray
    ): RecoveryAttemptGate.Ticket? {
        if (pending != null || activeTrial != null) return null
        val d = decision(input, diagnosis, context) ?: return null
        return admission.issue(d, context, roster, scope, trustedNow, profile)
            .also { pending = it }
    }

    private fun consumeProfile(
        ticket: RecoveryAttemptGate.Ticket, input: ShieldCoordinator.Input,
        diagnosis: AdaptiveEvidence.Input, context: RecoveryAttemptGate.Context,
        roster: SignedReserveRoster, scope: String, trustedNow: Long, profile: ByteArray
    ): ByteArray? {
        if (pending !== ticket) return null
        pending = null
        val d = decision(input, diagnosis, context)
        if (d == null || d.nodeId != ticket.candidate ||
            d.delayMs > ticket.notBeforeMs - ticket.issuedAtMs ||
            d.failures != ticket.failures) {
            admission.cancel()
            return null
        }
        return admission.consume(ticket, context, roster, scope, trustedNow, profile)
    }

    /** Consume signed admission and begin a trial as one synchronized operation. */
    @Synchronized fun beginVerification(
        ticket: RecoveryAttemptGate.Ticket, input: ShieldCoordinator.Input,
        diagnosis: AdaptiveEvidence.Input, context: RecoveryAttemptGate.Context,
        roster: SignedReserveRoster, scope: String, trustedNow: Long, profile: ByteArray
    ): Verification? {
        if (activeTrial != null) return null
        val bytes = consumeProfile(ticket, input, diagnosis, context, roster, scope, trustedNow, profile)
            ?: return null
        val trial = results.begin(ticket, context)
        if (trial == null) {
            bytes.fill(0)
            return null
        }
        activeTrial = trial
        activeRoster = roster
        trialTrustedNow = trustedNow
        // Caller owns the defensive profile copy and must clear it after use.
        return Verification(trial, bytes)
    }

    @Synchronized fun completeVerification(
        trial: CandidateVerificationResultGate.Trial, context: RecoveryAttemptGate.Context,
        node: String, measuredAtMs: Long, outcome: CandidateVerificationResultGate.Outcome,
        roster: SignedReserveRoster, scope: String, trustedNow: Long, profile: ByteArray
    ): CandidateVerificationResultGate.Result {
        if (activeTrial !== trial) return CandidateVerificationResultGate.Result.STALE
        val sameRoster = activeRoster === roster
        val timeNotReversed = trustedNow >= trialTrustedNow
        activeTrial = null
        activeRoster = null
        trialTrustedNow = 0
        if (!sameRoster || !timeNotReversed) {
            results.cancel()
            return CandidateVerificationResultGate.Result.STALE
        }
        try {
            // Require the current independently supplied signed profile again.
            // Never retain an extra credential copy after this check.
            roster.verifyProfile(trial.ticket.candidate, profile, context.configuration, trustedNow, scope).fill(0)
        } catch (_: java.security.GeneralSecurityException) {
            results.cancel()
            return CandidateVerificationResultGate.Result.STALE
        }
        return results.complete(trial, context, node, measuredAtMs, outcome)
    }

    @Synchronized fun cancel() {
        pending = null
        activeTrial = null
        activeRoster = null
        trialTrustedNow = 0
        admission.cancel()
        results.cancel()
    }
}


/**
 * Isolated candidate-verification result gate. No native calls or routing.
 * The caller must run a genuinely authenticated candidate-only test and
 * independently validate its provenance; this gate only checks binding and
 * freshness. A successful result permits further review, never a VPN switch.
 */
internal class CandidateVerificationResultGate {
    enum class Outcome { AUTHENTICATED_RESPONSE, NO_RESPONSE, AUTH_REJECTED, UNKNOWN }
    enum class Result { ACCEPTED_FOR_REVIEW, REJECTED, STALE }
    class Trial internal constructor(
        internal val ticket: RecoveryAttemptGate.Ticket,
        internal val startedAtMs: Long,
        internal val deadlineMs: Long
    )
    private var active: Trial? = null

    private fun current(t: RecoveryAttemptGate.Ticket, c: RecoveryAttemptGate.Context): Boolean =
        c.wantsVpn && c.networkAvailable && c.lockdown &&
            c.session == t.session && c.network == t.network &&
            c.configuration == t.configuration && c.activeNode == t.activeNode &&
            c.authorizedNodes == t.authorizedNodes &&
            t.activeNode in c.authorizedNodes && t.candidate in c.authorizedNodes &&
            c.nowMs >= t.notBeforeMs && c.nowMs < t.expiresAtMs &&
            c.nowMs < c.expiresAtMs

    /** Requires a ticket already consumed by signed admission, as enforced by caller. */
    @Synchronized fun begin(ticket: RecoveryAttemptGate.Ticket,
                            context: RecoveryAttemptGate.Context): Trial? {
        if (active != null || !current(ticket, context)) return null
        val deadline = minOf(ticket.expiresAtMs, context.expiresAtMs,
            context.nowMs + minOf(10_000L, Long.MAX_VALUE - context.nowMs))
        if (deadline <= context.nowMs) return null
        return Trial(ticket, context.nowMs, deadline).also { active = it }
    }

    /** At most one completion; stale and negative outcomes are never accepted. */
    @Synchronized fun complete(trial: Trial, context: RecoveryAttemptGate.Context,
                               node: String, measuredAtMs: Long, outcome: Outcome): Result {
        if (active !== trial) return Result.STALE
        active = null
        if (!current(trial.ticket, context) || context.nowMs >= trial.deadlineMs ||
            measuredAtMs < trial.startedAtMs || measuredAtMs > context.nowMs ||
            node != trial.ticket.candidate) return Result.STALE
        return if (outcome == Outcome.AUTHENTICATED_RESPONSE) Result.ACCEPTED_FOR_REVIEW
            else Result.REJECTED
    }

    @Synchronized fun cancel() { active = null }
}
