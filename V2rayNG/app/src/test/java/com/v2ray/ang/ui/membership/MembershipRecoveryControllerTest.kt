package com.v2ray.ang.ui.membership

import com.v2ray.ang.handler.*
import kotlinx.coroutines.*
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class MembershipRecoveryControllerTest {
    private val code = "JOKER-R-" + "A".repeat(64)
    private class Source(override val recoveryConfigured: Boolean = true) : MembershipSource {
        override val configured = true
        var membership = Membership("inactive", 0)
        var calls = 0
        var loseResponse = false
        override suspend fun fetch(key: String?) = membership
        override suspend fun prepareProfile(name: String) = membership
        override suspend fun issueRecoveryCode() = "JOKER-R-" + "A".repeat(64)
        override suspend fun recover(code: String): Membership {
            calls++
            membership = Membership("active", 6)
            if (loseResponse) throw MembershipException(MembershipError.NETWORK)
            return membership
        }
    }

    @Test fun restoreAndReconcileLostResponse() {
        for (lost in listOf(false, true)) {
            val source = Source().apply { loseResponse = lost }
            val scope = CoroutineScope(Job() + Dispatchers.Unconfined)
            try {
                val controller = MembershipController(source, scope)
                controller.onAction(MembershipAction.Refresh)
                controller.onAction(MembershipAction.Recover(code, "JOKER"))
                assertEquals(1, source.calls)
                assertEquals(Membership("active", 6), controller.state.value.membership)
                assertTrue(controller.state.value.profileSaved)
                controller.onAction(MembershipAction.Recover(code, "JOKER"))
                assertEquals(1, source.calls)
            } finally { scope.cancel() }
        }
    }

    @Test fun issueAndHideDoesNotExposeCodeInStateString() {
        val source = Source().apply { membership = Membership("active", 7) }
        val scope = CoroutineScope(Job() + Dispatchers.Unconfined)
        try {
            val controller = MembershipController(source, scope)
            controller.onAction(MembershipAction.Refresh)
            controller.onAction(MembershipAction.IssueRecovery)
            assertTrue(controller.state.value.recoveryCode?.value == code)
            assertFalse(controller.state.value.toString().contains(code))
            controller.onAction(MembershipAction.HideRecovery)
            assertNull(controller.state.value.recoveryCode)
        } finally { scope.cancel() }
    }

    @Test fun disabledAndInvalidInputNeverTransfer() {
        for (enabled in listOf(false, true)) {
            val source = Source(enabled)
            val scope = CoroutineScope(Job() + Dispatchers.Unconfined)
            try {
                val controller = MembershipController(source, scope)
                controller.onAction(MembershipAction.Refresh)
                controller.onAction(MembershipAction.Recover(if (enabled) "invalid" else code, "JOKER"))
                assertEquals(0, source.calls)
                assertEquals(MembershipError.RECOVERY_UNAVAILABLE, controller.state.value.error)
            } finally { scope.cancel() }
        }
    }
}
