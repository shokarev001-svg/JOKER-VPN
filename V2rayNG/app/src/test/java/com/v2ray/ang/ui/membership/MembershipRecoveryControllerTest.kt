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
        var profileCalls = 0
        var redemptionCalls = 0
        var statusCalls = 0
        var profileFailure: MembershipError? = null
        var loseResponse = false
        override suspend fun fetch(key: String?): Membership {
            if (key == null) statusCalls++ else redemptionCalls++
            return membership
        }
        override suspend fun prepareProfile(name: String): Membership {
            profileCalls++
            profileFailure?.let { throw MembershipException(it) }
            return membership
        }
        override suspend fun issueRecoveryCode() = "JOKER-R-" + "A".repeat(64)
        override suspend fun recover(code: String): Membership {
            calls++
            membership = Membership("active", 6)
            if (loseResponse) throw MembershipException(MembershipError.NETWORK)
            return membership
        }
    }

    @Test fun activeRefreshLoadsProfileWithoutRedeemingAgain() {
        val source = Source().apply { membership = Membership("active", 7) }
        val scope = CoroutineScope(Job() + Dispatchers.Unconfined)
        try {
            val controller = MembershipController(source, scope)
            controller.onAction(MembershipAction.RefreshProfile("JOKER"))
            assertEquals(1, source.profileCalls)
            assertEquals(0, source.statusCalls)
            assertEquals(0, source.redemptionCalls)
            assertEquals(Membership("active", 7), controller.state.value.membership)
            assertTrue(controller.state.value.profileSaved)
        } finally { scope.cancel() }
    }

    @Test fun refreshFailurePreservesConfirmedProfileAndAllowsRetry() {
        val source = Source().apply { membership = Membership("active", 7) }
        val scope = CoroutineScope(Job() + Dispatchers.Unconfined)
        try {
            val controller = MembershipController(source, scope)
            controller.onAction(MembershipAction.RefreshProfile("JOKER"))
            assertTrue(controller.state.value.profileSaved)
            source.profileFailure = MembershipError.PROFILE_UNAVAILABLE
            controller.onAction(MembershipAction.RefreshProfile("JOKER"))
            assertEquals(Membership("active", 7), controller.state.value.membership)
            assertEquals(MembershipError.PROFILE_UNAVAILABLE, controller.state.value.error)
            assertTrue(controller.state.value.profileSaved)
            source.profileFailure = null
            controller.onAction(MembershipAction.RefreshProfile("JOKER"))
            assertEquals(3, source.profileCalls)
            assertEquals(1, source.statusCalls)
            assertTrue(controller.state.value.profileSaved)
            assertEquals(0, source.redemptionCalls)
        } finally { scope.cancel() }
    }

    @Test fun statusTimeoutRetainsOnlyConfirmedProfileRollback() {
        val source = Source().apply { membership = Membership("active", 7) }
        val scope = CoroutineScope(Job() + Dispatchers.Unconfined)
        try {
            val controller = MembershipController(source, scope)
            controller.onAction(MembershipAction.RefreshProfile("JOKER"))
            assertTrue(controller.state.value.profileSaved)
            source.profileFailure = MembershipError.NETWORK
            controller.onAction(MembershipAction.RefreshProfile("JOKER"))
            assertEquals(MembershipError.NETWORK, controller.state.value.error)
            assertNull(controller.state.value.membership)
            assertTrue(controller.state.value.profileSaved)
            assertEquals(0, source.statusCalls)
            source.profileFailure = MembershipError.PROFILE_UNAVAILABLE
            controller.onAction(MembershipAction.RefreshProfile("JOKER"))
            assertEquals(Membership("active", 7), controller.state.value.membership)
            assertEquals(MembershipError.PROFILE_UNAVAILABLE, controller.state.value.error)
            assertTrue(controller.state.value.profileSaved)
        } finally { scope.cancel() }
    }

    @Test fun storageFailureFetchesOnlyEntitlementAndKeepsConfirmedProfile() {
        val source = Source().apply { membership = Membership("active", 7) }
        val scope = CoroutineScope(Job() + Dispatchers.Unconfined)
        try {
            val controller = MembershipController(source, scope)
            controller.onAction(MembershipAction.RefreshProfile("JOKER"))
            source.profileFailure = MembershipError.STORAGE
            controller.onAction(MembershipAction.RefreshProfile("JOKER"))
            assertEquals(1, source.statusCalls)
            assertEquals(0, source.redemptionCalls)
            assertEquals(MembershipError.STORAGE, controller.state.value.error)
            assertEquals(Membership("active", 7), controller.state.value.membership)
            assertTrue(controller.state.value.profileSaved)
        } finally { scope.cancel() }
    }

    @Test fun firstProfileFailureDoesNotInventSavedProfile() {
        val source = Source().apply {
            membership = Membership("active", 7)
            profileFailure = MembershipError.PROFILE_UNAVAILABLE
        }
        val scope = CoroutineScope(Job() + Dispatchers.Unconfined)
        try {
            val controller = MembershipController(source, scope)
            controller.onAction(MembershipAction.RefreshProfile("JOKER"))
            assertEquals(MembershipError.PROFILE_UNAVAILABLE, controller.state.value.error)
            assertFalse(controller.state.value.profileSaved)
        } finally { scope.cancel() }
    }

    @Test fun inactiveOrExpiredRefreshNeedsOnlyOneStatusWithProfileRequest() {
        for (status in listOf("inactive", "expired")) {
            val source = Source().apply { membership = Membership(status, 0) }
            val scope = CoroutineScope(Job() + Dispatchers.Unconfined)
            try {
                val controller = MembershipController(source, scope)
                controller.onAction(MembershipAction.RefreshProfile("JOKER"))
                assertEquals(1, source.profileCalls)
                assertEquals(0, source.statusCalls)
                assertFalse(controller.state.value.profileSaved)
                assertEquals(Membership(status, 0), controller.state.value.membership)
            } finally { scope.cancel() }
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
