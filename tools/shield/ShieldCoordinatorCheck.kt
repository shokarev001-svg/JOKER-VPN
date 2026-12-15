package com.v2ray.ang.joker.shield

fun main() {
    val pass = TrafficSafetyPolicy.Evidence.PASS
    val safe = TrafficSafetyPolicy.Input(true, true, true, 1, 1, true,
        pass, pass, pass, pass, 1000, 1000, networkGeneration = 7, evidenceNetworkGeneration = 7)
    val good = NodeSelectionPolicy.Node("a", 0, NodeSelectionPolicy.Health.TUNNEL_VERIFIED, 1000)
    val candidate = NodeSelectionPolicy.Node("b", 1, NodeSelectionPolicy.Health.TCP_ONLY, 1000)
    val base = ShieldCoordinator.Input(safe, listOf(good, candidate), "a", 0, evidenceNodeId = "a")
    var checks = 0
    fun verify(i: ShieldCoordinator.Input, action: ShieldCoordinator.Action) {
        check(ShieldCoordinator.decide(i).action == action)
        checks++
    }
    verify(base, ShieldCoordinator.Action.PROTECTED)
    verify(base.copy(evidenceNodeId = null), ShieldCoordinator.Action.RECHECK)
    verify(base.copy(evidenceNodeId = "b"), ShieldCoordinator.Action.RECHECK)
    verify(base.copy(currentId = "b", nodes = listOf(candidate.copy(health = NodeSelectionPolicy.Health.TUNNEL_VERIFIED))), ShieldCoordinator.Action.RECHECK)
    verify(base.copy(safety = safe.copy(userWantsVpn = false)), ShieldCoordinator.Action.STOPPED)
    verify(base.copy(safety = safe.copy(osLockdownConfirmed = false)), ShieldCoordinator.Action.REQUIRE_LOCKDOWN)
    verify(base.copy(safety = safe.copy(configurationValid = false)), ShieldCoordinator.Action.HOLD_UNSAFE)
    verify(base.copy(safety = safe.copy(dns = TrafficSafetyPolicy.Evidence.FAIL)), ShieldCoordinator.Action.HOLD_UNSAFE)
    verify(base.copy(safety = safe.copy(networkAvailable = false)), ShieldCoordinator.Action.WAIT_NETWORK)
    verify(base.copy(safety = safe.copy(sessionGeneration = 2)), ShieldCoordinator.Action.RECHECK)
    verify(base.copy(safety = safe.copy(networkGeneration = 8)), ShieldCoordinator.Action.RECHECK)
    verify(base.copy(safety = safe.copy(evidenceNetworkGeneration = -1)), ShieldCoordinator.Action.RECHECK)
    verify(base.copy(safety = safe.copy(networkGeneration = 8, evidenceNetworkGeneration = 8)), ShieldCoordinator.Action.PROTECTED)
    verify(base.copy(safety = safe.copy(ipv6 = TrafficSafetyPolicy.Evidence.UNKNOWN)), ShieldCoordinator.Action.RECHECK)
    verify(base.copy(nodes = emptyList()), ShieldCoordinator.Action.WAIT_NODE)
    verify(base.copy(nodes = listOf(good.copy(health = NodeSelectionPolicy.Health.AUTH_REJECTED), candidate)), ShieldCoordinator.Action.HOLD_UNSAFE)
    for (n in 0..5) {
        val i = base.copy(nodes = listOf(candidate), failures = n, jitterMs = 100)
        val d = ShieldCoordinator.decide(i)
        if (n == 5) check(d.action == ShieldCoordinator.Action.RETRIES_EXHAUSTED)
        else {
            check(d.action == ShieldCoordinator.Action.VERIFY_CANDIDATE)
            check(d.nodeId == "b")
            check(d.delayMs == (1000L shl n) + 100)
            check(d.failures == n + 1)
        }
        checks++
    }
    check(ShieldCoordinator.decide(base.copy(failures = 5)).failures == 0)
    checks++
    // A verified node must not turn stale or incomplete traffic evidence
    // into a protected status, including after a network/session change.
    verify(base.copy(safety = safe.copy(nowMs = 31001), nodes = listOf(good.copy(observedAtMs = 31001))), ShieldCoordinator.Action.RECHECK)
    for (t in TrafficSafetyPolicy.Evidence.entries)
        for (d in TrafficSafetyPolicy.Evidence.entries)
            for (v4 in TrafficSafetyPolicy.Evidence.entries)
                for (v6 in TrafficSafetyPolicy.Evidence.entries) {
                    val evidence = listOf(t, d, v4, v6)
                    val expected = when {
                        TrafficSafetyPolicy.Evidence.FAIL in evidence -> ShieldCoordinator.Action.HOLD_UNSAFE
                        evidence.all { it == pass } -> ShieldCoordinator.Action.PROTECTED
                        else -> ShieldCoordinator.Action.RECHECK
                    }
                    verify(base.copy(safety = safe.copy(tunnel = t, dns = d, ipv4 = v4, ipv6 = v6)), expected)
                }
    // An explicit stop wins even with a healthy node and recent evidence.
    for (n in 0..5) {
        verify(base.copy(failures = n, safety = safe.copy(userWantsVpn = false)), ShieldCoordinator.Action.STOPPED)
    }
    // Diagnostic bridge: decisions remain advisory and require independently
    // authenticated evidence from the caller.
    val unreachable = AdaptiveEvidence.Health.UNREACHABLE
    val verified = AdaptiveEvidence.Health.TUNNEL_VERIFIED
    val down = AdaptiveEvidence.Input("a", 9, 1000, true, true, unreachable,
        listOf("lab_a", "lab_b").map {
            AdaptiveEvidence.Observation(it, "a", 9, 1000, unreachable)
        }, localObservedAtMs = 1000)
    val recovery = base.copy(nodes = listOf(good.copy(health = NodeSelectionPolicy.Health.FAILED), candidate))
    fun diagnosed(i: ShieldCoordinator.Input, d: AdaptiveEvidence.Input, action: ShieldCoordinator.Action,
                  generation: Long = 9) {
        check(ShieldCoordinator.decideWithDiagnosis(i, d, generation).action == action)
        checks++
    }
    diagnosed(recovery, down, ShieldCoordinator.Action.VERIFY_CANDIDATE)
    check(ShieldCoordinator.decideWithDiagnosis(recovery, down, 9).nodeId == "b")
    diagnosed(recovery, down.copy(localObservedAtMs = null), ShieldCoordinator.Action.RECHECK)
    diagnosed(recovery, down.copy(observations = emptyList()), ShieldCoordinator.Action.RECHECK)
    diagnosed(recovery, down.copy(observations = down.observations.map { it.copy(health = verified) }), ShieldCoordinator.Action.RECHECK)
    diagnosed(recovery, down.copy(local = AdaptiveEvidence.Health.AUTH_REJECTED), ShieldCoordinator.Action.HOLD_UNSAFE)
    diagnosed(recovery, down, ShieldCoordinator.Action.RECHECK, generation = 10)
    diagnosed(recovery, down.copy(node = "b"), ShieldCoordinator.Action.RECHECK)
    diagnosed(recovery, down.copy(nowMs = 1001), ShieldCoordinator.Action.RECHECK)
    diagnosed(recovery.copy(failures = 5), down, ShieldCoordinator.Action.RETRIES_EXHAUSTED)
    diagnosed(recovery.copy(safety = safe.copy(userWantsVpn = false)), down, ShieldCoordinator.Action.STOPPED)
    diagnosed(recovery.copy(safety = safe.copy(osLockdownConfirmed = false)), down, ShieldCoordinator.Action.REQUIRE_LOCKDOWN)
    diagnosed(recovery.copy(safety = safe.copy(networkAvailable = false)), down, ShieldCoordinator.Action.WAIT_NETWORK)
    diagnosed(recovery.copy(safety = safe.copy(dns = TrafficSafetyPolicy.Evidence.FAIL)), down, ShieldCoordinator.Action.HOLD_UNSAFE)
    diagnosed(base, down, ShieldCoordinator.Action.RECHECK)
    diagnosed(base, down.copy(local = verified, observations = emptyList()), ShieldCoordinator.Action.PROTECTED)
    val gate = RecoveryAttemptGate()
    val ctx = RecoveryAttemptGate.Context(1, 7, 9, "a", setOf("a", "b"), 60_000, 1000, true, true, true)
    val request = ShieldCoordinator.Decision(ShieldCoordinator.Action.VERIFY_CANDIDATE, "b", 1000, 1)
    fun ticket() = checkNotNull(gate.issue(request, ctx))
    fun assertion(value: Boolean) { check(value); checks++ }
    val first = ticket()
    assertion(gate.issue(request, ctx) == null)
    assertion(!gate.consume(first, ctx))
    assertion(gate.consume(first, ctx.copy(nowMs = 2000)))
    assertion(!gate.consume(first, ctx.copy(nowMs = 2000)))
    for (changed in listOf(
        ctx.copy(session = 2), ctx.copy(network = 8), ctx.copy(configuration = 10),
        ctx.copy(activeNode = "b"), ctx.copy(authorizedNodes = setOf("a", "c")),
        ctx.copy(wantsVpn = false), ctx.copy(networkAvailable = false), ctx.copy(lockdown = false),
        ctx.copy(expiresAtMs = 2000)
    )) {
        val t = ticket()
        assertion(!gate.consume(t, changed.copy(nowMs = 2000)))
        assertion(!gate.consume(t, ctx.copy(nowMs = 2000)))
    }
    val expired = ticket()
    assertion(!gate.consume(expired, ctx.copy(nowMs = 31000)))
    val cancelled = ticket()
    gate.cancel()
    assertion(!gate.consume(cancelled, ctx.copy(nowMs = 2000)))
    assertion(gate.issue(request.copy(nodeId = "a"), ctx) == null)
    assertion(gate.issue(request.copy(nodeId = "c"), ctx) == null)
    assertion(gate.issue(request, ctx.copy(expiresAtMs = 2000)) == null)
    assertion(gate.issue(request.copy(delayMs = 0), ctx) == null)
    assertion(gate.issue(request.copy(failures = 0), ctx) == null)
    assertion(gate.issue(request.copy(action = ShieldCoordinator.Action.RECHECK), ctx) == null)
    val current = ticket()
    assertion(!gate.consume(cancelled, ctx.copy(nowMs = 2000)))
    assertion(gate.consume(current, ctx.copy(nowMs = 2000)))
    val keyGen = java.security.KeyPairGenerator.getInstance("RSA").apply { initialize(3072) }
    val keys = keyGen.generateKeyPair()
    val synthetic = byteArrayOf(97, 98, 99)
    val digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    val raw = ("JOKER-RESERVE-V1\nscope=lab\nnode=a:" + "0".repeat(64) +
        "\nnode=b:" + digest + "\n").toByteArray(Charsets.US_ASCII)
    val signature = java.security.Signature.getInstance("SHA256withRSA").apply {
        initSign(keys.private)
        update(SignedConfigVerifier.signingBytes(9, 990, 1060, raw))
    }.sign()
    val record = ConfigEnvelopeRecord(9, 990, 1060, raw, signature)
    fun roster() = SignedReserveRoster.verify(keys.public as java.security.interfaces.RSAPublicKey,
        9, 1000, "lab", record)
    val roster = roster()
    val admission = SignedRecoveryAdmission()
    fun admit() = checkNotNull(admission.issue(request, ctx, roster, "lab", 1000, synthetic))
    val due = ctx.copy(nowMs = 2000)
    val signed = admit()
    assertion(admission.issue(request, ctx, roster, "lab", 1000, synthetic) == null)
    val accepted = admission.consume(signed, due, roster, "lab", 1001, synthetic)
    assertion(accepted != null && accepted.contentEquals(synthetic) && accepted !== synthetic)
    assertion(admission.consume(signed, due, roster, "lab", 1001, synthetic) == null)
    assertion(admission.issue(request, ctx, roster, "other", 1000, synthetic) == null)
    assertion(admission.issue(request, ctx, roster, "lab", 1060, synthetic) == null)
    assertion(admission.issue(request, ctx, roster, "lab", 1000, byteArrayOf(0)) == null)
    assertion(admission.issue(request, ctx.copy(authorizedNodes = setOf("a", "b", "c")), roster, "lab", 1000, synthetic) == null)
    assertion(admission.issue(request, ctx.copy(configuration = 10), roster, "lab", 1000, synthetic) == null)
    for (changed in listOf(due.copy(network = 8), due.copy(session = 2),
        due.copy(lockdown = false), due.copy(wantsVpn = false), ctx)) {
        val t = admit()
        assertion(admission.consume(t, changed, roster, "lab", 1001, synthetic) == null)
        assertion(admission.consume(t, due, roster, "lab", 1001, synthetic) == null)
    }
    assertion(admission.consume(admit(), due, roster(), "lab", 1001, synthetic) == null)
    val reversedAdmission = admit()
    assertion(admission.consume(reversedAdmission, due, roster, "lab", 999, synthetic) == null)
    assertion(admission.consume(reversedAdmission, due, roster, "lab", 1001, synthetic) == null)
    assertion(admission.consume(admit(), due, roster, "lab", 1000, synthetic)?.contentEquals(synthetic) == true)
    assertion(admission.consume(admit(), due, roster, "lab", 1060, synthetic) == null)
    assertion(admission.consume(admit(), due, roster, "other", 1001, synthetic) == null)
    assertion(admission.consume(admit(), due, roster, "lab", 1001, byteArrayOf(0)) == null)
    val revoked = admit()
    admission.cancel()
    assertion(admission.consume(revoked, due, roster, "lab", 1001, synthetic) == null)
    assertion(admission.consume(admit(), due, roster, "lab", 1001, synthetic)?.contentEquals(synthetic) == true)
    val bridge = RecoveryDecisionBridge()
    fun bridgeTicket() = checkNotNull(bridge.issue(recovery, down, ctx, roster, "lab", 1000, synthetic))
    val currentRecovery = recovery.copy(safety = safe.copy(nowMs = 2000))
    val currentDown = down.copy(nowMs = 2000)
    val reversedBridge = bridgeTicket()
    assertion(bridge.beginVerification(reversedBridge, currentRecovery, currentDown, due, roster, "lab", 999, synthetic) == null)
    assertion(bridge.beginVerification(reversedBridge, currentRecovery, currentDown, due, roster, "lab", 1001, synthetic) == null)
    val readyTicket = bridgeTicket()
    assertion(bridge.beginVerification(readyTicket, currentRecovery, currentDown, due, roster, "lab", 1001, synthetic)?.profile?.contentEquals(synthetic) == true)
    assertion(bridge.beginVerification(readyTicket, currentRecovery, currentDown, due, roster, "lab", 1001, synthetic) == null)
    assertion(bridge.issue(recovery, down, ctx, roster, "lab", 1000, synthetic) == null)
    bridge.cancel()
    assertion(bridge.issue(recovery, down.copy(observations = emptyList()), ctx, roster, "lab", 1000, synthetic) == null)
    assertion(bridge.issue(recovery, down, ctx.copy(session = 2), roster, "lab", 1000, synthetic) == null)
    assertion(bridge.issue(recovery, down, ctx.copy(network = 8), roster, "lab", 1000, synthetic) == null)
    assertion(bridge.issue(recovery, down, ctx.copy(nowMs = 1001), roster, "lab", 1000, synthetic) == null)
    assertion(bridge.beginVerification(bridgeTicket(), base.copy(safety = safe.copy(nowMs = 2000)),
        currentDown.copy(local = verified, observations = emptyList()), due, roster, "lab", 1001, synthetic) == null)
    assertion(bridge.beginVerification(bridgeTicket(), currentRecovery, currentDown.copy(observations = emptyList()),
        due, roster, "lab", 1001, synthetic) == null)
    assertion(bridge.beginVerification(bridgeTicket(), currentRecovery, currentDown.copy(local = AdaptiveEvidence.Health.AUTH_REJECTED),
        due, roster, "lab", 1001, synthetic) == null)
    assertion(bridge.beginVerification(bridgeTicket(), currentRecovery.copy(failures = 1), currentDown,
        due, roster, "lab", 1001, synthetic) == null)
    assertion(bridge.beginVerification(bridgeTicket(), currentRecovery.copy(jitterMs = 100), currentDown,
        due, roster, "lab", 1001, synthetic) == null)
    val bridgeCancelled = bridgeTicket()
    bridge.cancel()
    assertion(bridge.beginVerification(bridgeCancelled, currentRecovery, currentDown, due, roster, "lab", 1001, synthetic) == null)
    val outcome = CandidateVerificationResultGate.Outcome.AUTHENTICATED_RESPONSE
    val acceptedResult = CandidateVerificationResultGate.Result.ACCEPTED_FOR_REVIEW
    val staleResult = CandidateVerificationResultGate.Result.STALE
    fun complete(trial: CandidateVerificationResultGate.Trial, context: RecoveryAttemptGate.Context,
                 node: String, measured: Long, result: CandidateVerificationResultGate.Outcome,
                 signedRoster: SignedReserveRoster = roster, scope: String = "lab",
                 trustedNow: Long = 1001, profile: ByteArray = synthetic): CandidateVerificationResultGate.Result =
        bridge.completeVerification(trial, context, node, measured, result, signedRoster, scope, trustedNow, profile)
    fun trial(): CandidateVerificationResultGate.Trial {
        val t = bridgeTicket()
        val v = checkNotNull(bridge.beginVerification(t, currentRecovery, currentDown, due, roster, "lab", 1001, synthetic))
        assertion(v.profile.contentEquals(synthetic))
        v.profile.fill(0)
        return v.trial
    }
    // A mutable caller set cannot change an issued ticket's exact authorization.
    val mutableNodes = mutableSetOf("a", "b")
    val rosterGate = RecoveryAttemptGate()
    val rosterTicket = checkNotNull(rosterGate.issue(request, ctx.copy(authorizedNodes = mutableNodes)))
    mutableNodes.add("c")
    assertion(!rosterGate.consume(rosterTicket, due.copy(authorizedNodes = mutableNodes)))
    assertion(!rosterGate.consume(rosterTicket, due))
    val mutableTrialNodes = mutableSetOf("a", "b")
    val mutableTicket = checkNotNull(bridge.issue(recovery, down, ctx.copy(authorizedNodes = mutableTrialNodes),
        roster, "lab", 1000, synthetic))
    val mutableVerification = checkNotNull(bridge.beginVerification(mutableTicket, currentRecovery,
        currentDown, due.copy(authorizedNodes = mutableTrialNodes), roster, "lab", 1001, synthetic))
    mutableVerification.profile.fill(0)
    mutableTrialNodes.add("c")
    assertion(complete(mutableVerification.trial,
        due.copy(authorizedNodes = mutableTrialNodes), "b", 2000, outcome) == staleResult)
    for (trusted in listOf(1000L, 1060L, 1061L)) {
        val expiredOrReversed = trial()
        assertion(complete(expiredOrReversed, due, "b", 2000, outcome, trustedNow = trusted) == staleResult)
        assertion(complete(expiredOrReversed, due, "b", 2000, outcome) == staleResult)
    }
    assertion(complete(trial(), due, "b", 2000, outcome, scope = "other") == staleResult)
    assertion(complete(trial(), due, "b", 2000, outcome, signedRoster = roster()) == staleResult)
    assertion(complete(trial(), due, "b", 2000, outcome, profile = byteArrayOf(0)) == staleResult)
    assertion(complete(trial(), due, "b", 2000, outcome, trustedNow = 1059) == acceptedResult)
    val goodTrial = trial()
    assertion(complete(goodTrial, due.copy(nowMs = 2100), "b", 2050, outcome) == acceptedResult)
    assertion(complete(goodTrial, due, "b", 2000, outcome) == staleResult)
    for (changed in listOf(due.copy(session = 2), due.copy(network = 8),
        due.copy(configuration = 10), due.copy(wantsVpn = false),
        due.copy(lockdown = false), due.copy(networkAvailable = false),
        due.copy(authorizedNodes = setOf("a")), due.copy(authorizedNodes = setOf("a", "b", "c")), due.copy(nowMs = 12000))) {
        assertion(complete(trial(), changed, "b", 2000, outcome) == staleResult)
    }
    assertion(complete(trial(), due, "a", 2000, outcome) == staleResult)
    assertion(complete(trial(), due, "b", 1999, outcome) == staleResult)
    assertion(complete(trial(), due, "b", 2001, outcome) == staleResult)
    for (negative in CandidateVerificationResultGate.Outcome.entries.filter { it != outcome }) {
        assertion(complete(trial(), due, "b", 2000, negative) == CandidateVerificationResultGate.Result.REJECTED)
    }
    val cancelledTrial = trial()
    bridge.cancel()
    assertion(complete(cancelledTrial, due, "b", 2000, outcome) == staleResult)
    val oneUse = bridgeTicket()
    val verification = checkNotNull(bridge.beginVerification(oneUse, currentRecovery, currentDown, due, roster, "lab", 1001, synthetic))
    verification.profile.fill(0)
    assertion(bridge.issue(recovery, down, ctx, roster, "lab", 1000, synthetic) == null)
    assertion(complete(verification.trial, due, "b", 2000, outcome) == acceptedResult)
    assertion(bridge.beginVerification(oneUse, currentRecovery, currentDown, due, roster, "lab", 1001, synthetic) == null)
    val nextTrial = trial()
    assertion(complete(verification.trial, due, "b", 2000, outcome) == staleResult)
    assertion(complete(nextTrial, due, "b", 2000, outcome) == acceptedResult)
    // Two simultaneous callbacks must not publish the same verification twice.
    val concurrentTrial = trial()
    val ready = java.util.concurrent.CountDownLatch(2)
    val go = java.util.concurrent.CountDownLatch(1)
    val pool = java.util.concurrent.Executors.newFixedThreadPool(2)
    try {
        val callbacks = (1..2).map {
            pool.submit<CandidateVerificationResultGate.Result> {
                ready.countDown()
                check(go.await(5, java.util.concurrent.TimeUnit.SECONDS))
                complete(concurrentTrial, due, "b", 2000, outcome)
            }
        }
        check(ready.await(5, java.util.concurrent.TimeUnit.SECONDS))
        go.countDown()
        val results = callbacks.map { it.get(5, java.util.concurrent.TimeUnit.SECONDS) }
        assertion(results.count { it == acceptedResult } == 1)
        assertion(results.count { it == staleResult } == 1)
        assertion(complete(concurrentTrial, due, "b", 2000, outcome) == staleResult)
        // Once cancel returns, a previously queued completion must remain stale.
        val stoppedTrial = trial()
        val waiting = java.util.concurrent.CountDownLatch(1)
        val cancelled = java.util.concurrent.CountDownLatch(1)
        val delayed = pool.submit<CandidateVerificationResultGate.Result> {
            waiting.countDown()
            check(cancelled.await(5, java.util.concurrent.TimeUnit.SECONDS))
            complete(stoppedTrial, due, "b", 2000, outcome)
        }
        check(waiting.await(5, java.util.concurrent.TimeUnit.SECONDS))
        bridge.cancel()
        val restartedTrial = trial()
        cancelled.countDown()
        assertion(delayed.get(5, java.util.concurrent.TimeUnit.SECONDS) == staleResult)
        assertion(complete(restartedTrial, due, "b", 2000, outcome) == acceptedResult)
    } finally {
        go.countDown()
        pool.shutdownNow()
        check(pool.awaitTermination(5, java.util.concurrent.TimeUnit.SECONDS))
    }
    println("ShieldCoordinator: $checks scenarios passed")
}
