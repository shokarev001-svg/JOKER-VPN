package com.v2ray.ang.joker.shield

/**
 * Experimental verification-only bridge. Re-evaluates diagnosis before use
 * of a signed admission ticket. Inputs must be current and independently
 * authenticated by the caller. No I/O, native execution or route changes.
 */
internal class RecoveryDecisionBridge {
    private val local = LocalProbeWindow()
    private val admission = SignedRecoveryAdmission()
    private val results = CandidateVerificationResultGate()
    private var activeTrial: CandidateVerificationResultGate.Trial? = null
    private var activeRoster: SignedReserveRoster? = null
    private var trialTrustedNow: Long = 0

    class Verification internal constructor(val trial: CandidateVerificationResultGate.Trial, val profile: ByteArray)
    private var pending: RecoveryAttemptGate.Ticket? = null

    @Synchronized fun beginLocalProbe(context: RecoveryAttemptGate.Context): LocalProbeWindow.Probe? {
        if (pending != null || activeTrial != null) return null
        return local.begin(context)
    }

    @Synchronized fun finishLocalProbe(
        probe: LocalProbeWindow.Probe, context: RecoveryAttemptGate.Context,
        timeoutAtMs: Long?, verifiedControlAtMs: Long?
    ): Boolean = local.finish(probe, context, timeoutAtMs, verifiedControlAtMs)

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
            ShieldCoordinator.decideWithDiagnosis(input, diagnosis, context.configuration,
                local.confirms(context, diagnosis.localObservedAtMs))
                .takeIf { it.action == ShieldCoordinator.Action.VERIFY_CANDIDATE }
        } catch (_: IllegalArgumentException) { null }
    }

    @Synchronized fun issue(
        input: ShieldCoordinator.Input, diagnosis: AdaptiveEvidence.Input,
        context: RecoveryAttemptGate.Context, roster: SignedReserveRoster,
        scope: String, trustedNow: Long, profile: ByteArray
    ): RecoveryAttemptGate.Ticket? {
        if (pending != null || activeTrial != null) return null
        val d = decision(input, diagnosis, context) ?: run {
            local.retainFirstOnly(context, diagnosis)
            return null
        }
        val candidate = d.nodeId ?: return null
        // Two names for identical signed bytes cannot provide a reserve.
        if (roster.nodes()[context.activeNode] == roster.nodes()[candidate]) return null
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
        // Consume this window even if the trial is rejected or cancelled.
        local.clear()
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
        local.clear()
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


/**
 * A single owner serializes local measurements with admission. The device must
 * bind both requests to the same underlying network. A verified control is an
 * independent authenticated response, never an open port or an HTTP redirect.
 * All timestamps here are elapsed milliseconds. No credentials are retained.
 */
internal class LocalProbeWindow {
    class Probe internal constructor(internal val start: RecoveryAttemptGate.Context)
    private class Timeout(val probe: Probe, val failed: Long, val control: Long)
    private var running: Probe? = null
    private var first: Timeout? = null
    private var second: Timeout? = null

    private fun valid(c: RecoveryAttemptGate.Context) =
        c.wantsVpn && c.networkAvailable && c.lockdown && c.nowMs >= 0 &&
            c.session >= 0 && c.network >= 0 && c.configuration > 0 &&
            c.authorizedNodes.size in 2..32 && c.activeNode in c.authorizedNodes && c.nowMs < c.expiresAtMs

    private fun matches(p: Probe, c: RecoveryAttemptGate.Context): Boolean {
        val a = p.start
        return valid(c) && a.session == c.session && a.network == c.network &&
            a.configuration == c.configuration && a.activeNode == c.activeNode &&
            a.authorizedNodes == c.authorizedNodes && a.nowMs <= c.nowMs &&
            c.nowMs < a.expiresAtMs
    }

    fun clear() {
        running = null
        first = null
        second = null
    }

    fun begin(c: RecoveryAttemptGate.Context): Probe? {
        if (running != null || !valid(c)) {
            clear()
            return null
        }
        val last = second ?: first
        if (last != null && (!matches(last.probe, c) || c.nowMs < last.control)) clear()
        return Probe(c.copy(authorizedNodes = c.authorizedNodes.toSet())).also { running = it }
    }

    // Every non-timeout, including an authentication error, breaks the sequence.
    // The owner must cancel recovery on stop, handover or authentication loss.
    fun finish(p: Probe, c: RecoveryAttemptGate.Context, timeoutAtMs: Long?,
               verifiedControlAtMs: Long?): Boolean {
        if (running !== p) return false
        running = null
        if (!matches(p, c) || timeoutAtMs == null || verifiedControlAtMs == null ||
            !validRound(p.start.nowMs, timeoutAtMs, verifiedControlAtMs, c.nowMs)) {
            clear()
            return false
        }
        val last = second ?: first
        val next = Timeout(p, timeoutAtMs, verifiedControlAtMs)
        if (last == null || !validPair(last.failed, last.control, p.start.nowMs, c.nowMs) || !matches(last.probe, c)) {
            first = next
            second = null
            return false
        }
        first = last
        second = next
        return true
    }

    // The coordinator can be queried after the first timeout. A denial must
    // preserve that first sample only while its exact diagnosis remains current.
    fun retainFirstOnly(c: RecoveryAttemptGate.Context, diagnosis: AdaptiveEvidence.Input) {
        val a = first
        if (a == null || second != null || !matches(a.probe, c) ||
            diagnosis.local != AdaptiveEvidence.Health.UNREACHABLE ||
            diagnosis.node != c.activeNode || diagnosis.configuration != c.configuration ||
            diagnosis.localObservedAtMs != a.failed || diagnosis.nowMs != c.nowMs ||
            !diagnosis.wantsVpn || !diagnosis.networkAvailable) clear()
    }

    fun confirms(c: RecoveryAttemptGate.Context, failedAtMs: Long?): Boolean {
        val a = first ?: return false
        val b = second ?: return false
        return running == null && matches(a.probe, c) && matches(b.probe, c) &&
            c.nowMs >= b.control && c.nowMs - a.failed <= 30_000L && b.failed == failedAtMs
    }

    companion object {
        private fun validRound(start: Long, timeout: Long, control: Long, now: Long) =
            start >= 0 && timeout in start..now && control in timeout..now &&
                control - timeout <= 5_000L && now - timeout <= 30_000L

        // A slow second connect must never count as the quiet interval between probes.
        private fun validPair(first: Long, control: Long, secondStart: Long, now: Long) =
            secondStart - control >= 1_000L && now - first <= 30_000L

        // Numeric public IPv4 only. Never resolve a user-supplied host on a direct path.
        fun address(host: String): ByteArray? {
            val parts = host.split('.')
            if (parts.size != 4 || parts.any { !it.matches(Regex("0|[1-9][0-9]{0,2}")) }) return null
            val octets = parts.map { it.toInt() }
            val (a, b, c) = octets
            if (octets.any { it > 255 } || a == 0 || a == 10 || a == 127 || a >= 224 ||
                a == 100 && b in 64..127 || a == 169 && b == 254 || a == 172 && b in 16..31 ||
                a == 192 && (b == 168 || b == 0 && c in setOf(0, 2) || b == 88 && c == 99) ||
                a == 198 && (b in 18..19 || b == 51 && c == 100) ||
                a == 203 && b == 0 && c == 113) return null
            return ByteArray(4) { octets[it].toByte() }
        }

        // Only the configured HTTPS origin. No arbitrary URLs, DNS, HTTP or tokens.
        fun controlOrigin(base: String, primary: String): Pair<String, Int>? {
            val match = Regex("https://([0-9.]+)(?::([0-9]{1,5}))?").matchEntire(base) ?: return null
            val host = match.groupValues[1]
            val port = match.groupValues[2].ifEmpty { "443" }.toInt()
            if (host == primary || address(host) == null || port !in 1..65535) return null
            return host to port
        }

        // An unsigned active subscription can diagnose the route but cannot mint a
        // recovery ticket. All samples live within this one device request.
        suspend fun observe(
            current: () -> Boolean, elapsed: () -> Long, connect: suspend () -> Connection,
            control: suspend () -> Boolean, pause: suspend () -> Unit
        ): Observation {
            var first = 0L
            var verified = 0L
            repeat(2) { index ->
                if (!current()) return Observation.STALE
                val start = elapsed()
                if (index == 1 && !validPair(first, verified, start, start)) return Observation.STALE
                val result = connect()
                val failed = elapsed()
                if (!current() || failed < start) return Observation.STALE
                when (result) {
                    Connection.OPEN -> return Observation.TCP_OPEN
                    Connection.ERROR -> return Observation.INDETERMINATE
                    Connection.TIMEOUT -> Unit
                }
                val authenticated = control()
                val response = elapsed()
                if (!current()) return Observation.STALE
                if (!authenticated) return Observation.NO_CONTROL
                val now = elapsed()
                if (!validRound(start, failed, response, now)) return Observation.STALE
                if (index == 1) {
                    return if (validPair(first, verified, start, now)) Observation.REPEATED_TIMEOUT
                    else Observation.STALE
                }
                first = failed
                verified = response
                pause()
            }
            return Observation.INDETERMINATE
        }
    }

    enum class Connection { OPEN, TIMEOUT, ERROR }
    enum class Observation { TCP_OPEN, INDETERMINATE, STALE, NO_CONTROL, REPEATED_TIMEOUT }
}
