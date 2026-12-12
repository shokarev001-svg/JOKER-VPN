package com.v2ray.ang.joker.shield

/**
 * Experimental verification-only bridge. Re-evaluates diagnosis before use
 * of a signed admission ticket. Inputs must be current and independently
 * authenticated by the caller. No I/O, native execution or route changes.
 */
internal class RecoveryDecisionBridge {
    private val admission = SignedRecoveryAdmission()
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
        if (pending != null) return null
        val d = decision(input, diagnosis, context) ?: return null
        return admission.issue(d, context, roster, scope, trustedNow, profile)
            .also { pending = it }
    }

    @Synchronized fun consume(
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

    @Synchronized fun cancel() {
        pending = null
        admission.cancel()
    }
}
