package com.v2ray.ang.joker.shield

import java.security.GeneralSecurityException

/**
 * Chooses a path for new synthetic requests in a paired, prestarted lab session.
 * No VPN, TUN, persistence or native calls. A choice is never authorization to
 * change a live route. The owner binds immutable peers to the verified bytes,
 * supplies trusted time and serializes dispatch with lifecycle invalidation.
 */
internal class PhoenixRecovery private constructor(
    private val origin: Epoch,
    private val roster: SignedReserveRoster,
    private val primary: String,
    private val standby: String
) {
    data class Epoch(
        val session: Long, val network: Long, val version: Long, val scope: String,
        val elapsedMs: Long, val trustedSeconds: Long, val validUntilMs: Long,
        val running: Boolean, val online: Boolean, val locked: Boolean
    )

    enum class Proof { MATCH, UNREACHABLE, REJECTED, UNKNOWN }
    class Round internal constructor(val active: String, val other: String, internal val start: Long)

    private var previous = origin
    private var pending: Round? = null
    private var stopped = false
    private var active = primary
    private var verifiedAt: Long? = null
    private var firstLoss: Long? = null
    private var lastSwitch: Long? = null

    @Synchronized fun stop() {
        stopped = true
        pending = null
        verifiedAt = null
        firstLoss = null
    }

    private fun current(now: Epoch): Boolean {
        if (stopped) return false
        if (now.session != origin.session || now.network != origin.network ||
            now.scope != origin.scope || now.version != origin.version ||
            now.elapsedMs < previous.elapsedMs || now.trustedSeconds < previous.trustedSeconds ||
            now.validUntilMs != origin.validUntilMs || now.elapsedMs >= now.validUntilMs ||
            (now.elapsedMs - origin.elapsedMs) / 1000 >= roster.expires - origin.trustedSeconds ||
            now.trustedSeconds >= roster.expires || !now.running || !now.online || !now.locked) {
            stop()
            return false
        }
        previous = now
        return true
    }

    @Synchronized fun begin(now: Epoch): Round? {
        if (!current(now)) return null
        pending?.let {
            if (now.elapsedMs - it.start <= ROUND_MS) return null
            firstLoss = null
            verifiedAt = null
        }
        return Round(active, if (active == primary) standby else primary, now.elapsedMs)
            .also { pending = it }
    }

    // One fresh, independent probe per path per round. No retry of payloads.
    @Synchronized fun finish(round: Round, now: Epoch, selected: Proof, alternate: Proof) {
        if (pending !== round || !current(now)) return
        pending = null
        verifiedAt = null
        val first = firstLoss
        firstLoss = null
        if (now.elapsedMs - round.start > ROUND_MS) return
        if (selected == Proof.REJECTED) {
            stop()
            return
        }
        if (selected == Proof.MATCH) {
            verifiedAt = round.start
            return
        }
        if (selected != Proof.UNREACHABLE || alternate != Proof.MATCH) return
        if (lastSwitch?.let { now.elapsedMs - it < HOLD_MS } == true) return
        if (first == null || now.elapsedMs - first > WINDOW_MS) {
            firstLoss = now.elapsedMs
            return
        }
        if (round.start - first < GAP_MS) {
            firstLoss = first
            return
        }
        active = round.other
        lastSwitch = now.elapsedMs
        verifiedAt = round.start
    }

    @Synchronized fun path(now: Epoch): String? {
        if (!current(now)) return null
        val verified = verifiedAt ?: return null
        return active.takeIf { now.elapsedMs - verified <= FRESH_MS }
    }

    companion object {
        private const val ROUND_MS = 8_000L
        private const val FRESH_MS = 10_000L
        private const val WINDOW_MS = 15_000L
        private const val GAP_MS = 1_000L
        private const val HOLD_MS = 15_000L

        fun open(epoch: Epoch, roster: SignedReserveRoster, primary: String, primaryBytes: ByteArray,
                 standby: String, standbyBytes: ByteArray): PhoenixRecovery? {
            if (epoch.session < 0 || epoch.network < 0 || epoch.elapsedMs < 0 ||
                roster.nodes().keys != setOf(primary, standby) ||
                roster.nodes()[primary] == roster.nodes()[standby]) return null
            try {
                roster.verifyProfile(primary, primaryBytes, epoch.version, epoch.trustedSeconds, epoch.scope).fill(0)
                roster.verifyProfile(standby, standbyBytes, epoch.version, epoch.trustedSeconds, epoch.scope).fill(0)
            } catch (_: GeneralSecurityException) {
                return null
            }
            return PhoenixRecovery(epoch, roster, primary, standby).takeIf { it.current(epoch) }
        }
    }
}
