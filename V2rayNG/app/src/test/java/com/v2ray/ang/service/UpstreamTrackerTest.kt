package com.v2ray.ang.service

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class UpstreamTrackerTest {
    @Test fun firstNetworkDoesNotRestartCore() {
        val state = UpstreamTracker<String>()
        assertFalse(state.available("wifi"))
        assertFalse(state.available("wifi"))
        assertTrue(state.isCurrent("wifi"))
    }

    @Test fun staleLossDoesNotClearNewNetwork() {
        val state = UpstreamTracker<String>()
        state.available("cellular")
        assertTrue(state.available("wifi"))
        assertFalse(state.lost("cellular"))
        assertTrue(state.isCurrent("wifi"))
    }

    @Test fun reconnectsAfterCompleteLossEvenWithSameNetworkIdentity() {
        val state = UpstreamTracker<String>()
        state.available("wifi")
        assertTrue(state.lost("wifi"))
        assertFalse(state.isCurrent("wifi"))
        assertTrue(state.available("wifi"))
        assertFalse(state.available("wifi"))
    }

    @Test fun reconnectsToDifferentNetworkAfterLoss() {
        val state = UpstreamTracker<String>()
        state.available("wifi")
        state.lost("wifi")
        assertTrue(state.available("cellular"))
        assertTrue(state.isCurrent("cellular"))
    }

    @Test fun resetStartsNewSessionWithoutRestart() {
        val state = UpstreamTracker<String>()
        state.available("wifi")
        state.lost("wifi")
        state.reset()
        assertFalse(state.available("cellular"))
    }
}
