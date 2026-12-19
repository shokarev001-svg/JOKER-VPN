package com.v2ray.ang.joker.shield

import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class LocalProbeWindowTest {
    private val window = LocalProbeWindow()
    private fun at(ms: Long) = RecoveryAttemptGate.Context(
        1, 7, 9, "a", setOf("a", "b"), 60_000, ms, true, true, true)

    private fun firstTimeout() {
        val probe = checkNotNull(window.begin(at(0)))
        assertFalse(window.finish(probe, at(1200), 1000, 1100))
    }

    @Test fun consecutiveControlledTimeoutsExpireTogether() {
        firstTimeout()
        val probe = checkNotNull(window.begin(at(2100)))
        assertTrue(window.finish(probe, at(3000), 2800, 2900))
        assertTrue(window.confirms(at(31000), 2800))
        assertFalse(window.confirms(at(31001), 2800))
        assertFalse(window.confirms(at(3200).copy(network = 8), 2800))
        window.clear()
        assertFalse(window.confirms(at(3200), 2800))
    }

    @Test fun longConnectDoesNotReplaceThePauseBetweenProbes() {
        firstTimeout()
        val early = checkNotNull(window.begin(at(2099)))
        assertFalse(window.finish(early, at(5300), 5099, 5200))
        assertFalse(window.confirms(at(5300), 5099))
    }

    @Test fun successfulOrUncontrolledProbeBreaksSequence() {
        for (result in listOf(null, 2800L)) {
            window.clear()
            firstTimeout()
            val probe = checkNotNull(window.begin(at(1500)))
            assertFalse(window.finish(probe, at(3000), result, null))
            val next = checkNotNull(window.begin(at(3100)))
            assertFalse(window.finish(next, at(5000), 4800, 4900))
        }
    }

    @Test fun cancelledOverlappingOrLateRepliesCannotCompletePair() {
        firstTimeout()
        val stale = checkNotNull(window.begin(at(1600)))
        assertNull(window.begin(at(1700)))
        assertFalse(window.finish(stale, at(3000), 2800, 2900))
        assertNotNull(window.begin(at(3100)))
        window.clear()
        assertFalse(window.finish(stale, at(3200), 2800, 2900))
        assertFalse(window.confirms(at(3300), 2800))
    }

    @Test fun noControlForSharedHostUntrustedSchemesOrNonPublicDestinations() {
        val primary = "8.8.8.8"
        assertNotNull(LocalProbeWindow.controlOrigin("https://1.1.1.1:8444", primary))
        for (origin in listOf("", "http://1.1.1.1", "https://8.8.8.8:8444",
            "https://127.0.0.1", "https://10.0.0.1", "https://1.1.1.1/path",
            "https://1.1.1.1:65536", "https://1.1.1.1:0", "https://example.org"))
            assertNull(LocalProbeWindow.controlOrigin(origin, primary))
    }
}
