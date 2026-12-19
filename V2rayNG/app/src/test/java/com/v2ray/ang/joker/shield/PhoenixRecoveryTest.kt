package com.v2ray.ang.joker.shield

import com.v2ray.ang.joker.shield.PhoenixRecovery.Proof
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.TestInstance

@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class PhoenixRecoveryTest {
    private fun signedRoster(a: ByteArray, b: ByteArray): SignedReserveRoster {
        val key = java.security.KeyPairGenerator.getInstance("RSA").apply { initialize(3072) }.generateKeyPair()
        fun digest(bytes: ByteArray) = java.security.MessageDigest.getInstance("SHA-256")
            .digest(bytes).joinToString("") { "%02x".format(java.util.Locale.ROOT, it) }
        val payload = "JOKER-RESERVE-V1\nscope=lab\nnode=a:${digest(a)}\nnode=b:${digest(b)}\n"
            .toByteArray(Charsets.US_ASCII)
        val signature = java.security.Signature.getInstance("SHA256withRSA").run {
            initSign(key.private)
            update(SignedConfigVerifier.signingBytes(7, 100, 200, payload))
            sign()
        }
        return SignedReserveRoster.verify(key.public as java.security.interfaces.RSAPublicKey, 7,
            100, "lab", ConfigEnvelopeRecord(7, 100, 200, payload, signature))
    }

    private val a = byteArrayOf(1)
    private val b = byteArrayOf(2)
    private val roster = signedRoster(a, b)
    private fun at(t: Long) = PhoenixRecovery.Epoch(1, 2, 7, "lab", t, 100, 120000, true, true, true)
    private fun fresh() = checkNotNull(PhoenixRecovery.open(at(0), roster, "a", a, "b", b))
    private fun PhoenixRecovery.sample(t: Long, selected: Proof, alternate: Proof = Proof.MATCH) {
        finish(checkNotNull(begin(at(t))), at(t + 10), selected, alternate)
    }

    @Test fun onlyTwoIndependentLossesSelectTheVerifiedAlternate() {
        val p = fresh()
        assertNull(p.path(at(0)))
        p.sample(0, Proof.MATCH)
        assertEquals("a", p.path(at(10)))
        p.sample(100, Proof.UNREACHABLE)
        assertNull(p.path(at(110)))
        p.sample(1109, Proof.UNREACHABLE)
        assertNull(p.path(at(1119)))
        p.sample(1120, Proof.UNREACHABLE)
        assertEquals("b", p.path(at(1130)))
        p.sample(1200, Proof.MATCH)
        assertEquals("b", p.path(at(1210)))
        p.sample(1300, Proof.UNREACHABLE)
        p.sample(2600, Proof.UNREACHABLE)
        assertNull(p.path(at(2610)))
        p.sample(17000, Proof.UNREACHABLE)
        p.sample(18100, Proof.UNREACHABLE)
        assertEquals("a", p.path(at(18110)))
    }

    @Test fun dualOutageOrAmbiguousEvidenceResetsThePair() {
        for (other in listOf(Proof.UNKNOWN, Proof.REJECTED, Proof.UNREACHABLE)) {
            val p = fresh()
            p.sample(0, Proof.UNREACHABLE)
            p.sample(1100, Proof.UNREACHABLE, other)
            p.sample(2200, Proof.UNREACHABLE)
            assertNull(p.path(at(2210)))
            p.sample(3300, Proof.UNKNOWN)
            p.sample(4400, Proof.UNREACHABLE)
            assertNull(p.path(at(4410)))
            p.sample(20000, Proof.UNREACHABLE)
            assertNull(p.path(at(20010)))
        }
    }

    @Test fun staleDuplicateAndOverlappingRoundsCannotRestoreAPath() {
        val p = fresh()
        val old = checkNotNull(p.begin(at(0)))
        assertNull(p.begin(at(5)))
        val next = checkNotNull(p.begin(at(8001)))
        p.finish(old, at(8002), Proof.MATCH, Proof.MATCH)
        assertNull(p.path(at(8002)))
        p.finish(next, at(8003), Proof.UNKNOWN, Proof.MATCH)
        p.finish(next, at(8004), Proof.MATCH, Proof.MATCH)
        assertNull(p.path(at(8005)))
        p.sample(8100, Proof.MATCH)
        assertNull(p.path(at(18101)))
        p.finish(checkNotNull(p.begin(at(19000))), at(27001), Proof.MATCH, Proof.MATCH)
        assertNull(p.path(at(27001)))
    }

    @Test fun invalidationIsTerminalEvenIfAnOldSuccessArrives() {
        val t = at(20)
        for (invalid in listOf(t.copy(session = 2), t.copy(network = 3), t.copy(version = 8),
            t.copy(scope = "other"), t.copy(locked = false), t.copy(online = false),
            t.copy(running = false), t.copy(validUntilMs = 140000), t.copy(trustedSeconds = 200),
            t.copy(trustedSeconds = 99), at(1), at(100000))) {
            val p = fresh()
            p.sample(0, Proof.MATCH)
            val pending = checkNotNull(p.begin(at(15)))
            assertNull(p.path(invalid))
            p.finish(pending, at(21), Proof.MATCH, Proof.MATCH)
            assertNull(p.begin(at(22)))
        }
        val p = fresh()
        p.sample(0, Proof.REJECTED)
        assertNull(p.begin(at(1000)))
        val closed = fresh()
        closed.stop()
        assertNull(closed.begin(at(1)))
    }

    @Test fun unsignedReplacementOrClonedPeerCannotEnterTheSession() {
        assertNull(PhoenixRecovery.open(at(0), roster, "a", a, "b", a))
        assertNull(PhoenixRecovery.open(at(0), roster, "a", b, "b", b))
        assertNull(PhoenixRecovery.open(at(0), roster, "a", a, "x", b))
        assertNull(PhoenixRecovery.open(at(0), signedRoster(a, a), "a", a, "b", a))
        assertNull(PhoenixRecovery.open(at(0).copy(version = 6), roster, "a", a, "b", b))
        assertNull(PhoenixRecovery.open(at(0).copy(scope = "other"), roster, "a", a, "b", b))
    }
}
