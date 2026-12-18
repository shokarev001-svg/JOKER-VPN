package com.v2ray.ang.joker.shield

import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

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
        val probe = checkNotNull(window.begin(at(1500)))
        assertTrue(window.finish(probe, at(3000), 2800, 2900))
        assertTrue(window.confirms(at(31000), 2800))
        assertFalse(window.confirms(at(31001), 2800))
        assertFalse(window.confirms(at(3200).copy(network = 8), 2800))
        window.clear()
        assertFalse(window.confirms(at(3200), 2800))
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
}
