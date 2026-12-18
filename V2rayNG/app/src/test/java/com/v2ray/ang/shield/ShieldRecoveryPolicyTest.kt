package com.v2ray.ang.shield

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import com.v2ray.ang.shield.ShieldRecoveryPolicy.State

class ShieldRecoveryPolicyTest {
    @Test fun requiresVerification() {
        val p = ShieldRecoveryPolicy()
        assertEquals(State.VERIFYING, p.start(true).state)
        assertEquals(State.CONNECTED, p.verified(true).state)
    }
    @Test fun boundedRetries() {
        val p = ShieldRecoveryPolicy()
        p.start(true)
        var now = 0L
        for (delay in listOf(2000L, 5000L, 15000L)) {
            val pending = p.failed(now, true)
            assertEquals(State.BACKOFF, pending.state)
            assertEquals(now + delay, pending.retryAtMs)
            assertEquals(pending, p.failed(now, true))
            assertEquals(pending, p.tick(now + delay - 1, true))
            now += delay
            assertEquals(State.VERIFYING, p.tick(now, true).state)
        }
        assertEquals(State.EXHAUSTED, p.failed(now, true).state)
        assertEquals(State.EXHAUSTED, p.tick(now + 60000, true).state)
    }
    @Test fun disconnectCancelsRecovery() {
        val p = ShieldRecoveryPolicy()
        p.start(true)
        p.failed(0, true)
        p.disconnect()
        assertEquals(State.STOPPED, p.tick(99999, true).state)
        assertEquals(State.STOPPED, p.verified(true).state)
    }
    @Test fun expiredSubscriptionStopsRecovery() {
        val p = ShieldRecoveryPolicy()
        assertEquals(State.UNAUTHORIZED, p.start(false).state)
        p.start(true)
        p.failed(0, true)
        assertEquals(State.UNAUTHORIZED, p.tick(99999, false).state)
        assertEquals(State.UNAUTHORIZED, p.verified(true).state)
    }
    @Test fun healthyTunnelResetsBudget() {
        val p = ShieldRecoveryPolicy()
        p.start(true)
        p.failed(0, true)
        p.tick(2000, true)
        assertEquals(0, p.verified(true).attempts)
        assertEquals(1, p.failed(3000, true).attempts)
    }
    @Test fun staleVerificationDuringBackoffIgnored() {
        val p = ShieldRecoveryPolicy()
        p.start(true)
        val pending = p.failed(0, true)
        assertEquals(pending, p.verified(true))
    }
}
