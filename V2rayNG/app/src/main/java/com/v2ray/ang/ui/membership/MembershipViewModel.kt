package com.v2ray.ang.ui.membership

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.v2ray.ang.handler.Membership
import com.v2ray.ang.handler.MembershipError
import com.v2ray.ang.handler.SavedRoute
import com.v2ray.ang.handler.MembershipException
import com.v2ray.ang.handler.MembershipRepository
import com.v2ray.ang.handler.MembershipSource
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import java.util.Locale

class RecoverySecret(val value: String) {
    override fun toString() = "[redacted]"
}

data class MembershipUiState(
    val configured: Boolean,
    val loading: Boolean = false,
    val membership: Membership? = null,
    val error: MembershipError? = null,
    val profileSaved: Boolean = false,
    val recoveryCode: RecoverySecret? = null,
    val savedRoute: SavedRoute? = null,
    val offlineChoice: Boolean = false,
)

sealed interface MembershipAction {
    data object Refresh : MembershipAction
    data class RefreshProfile(val name: String) : MembershipAction
    data class Redeem(val key: String, val profileName: String? = null) : MembershipAction
    data class PrepareProfile(val name: String) : MembershipAction
    data class ChangeRoute(val expected: SavedRoute) : MembershipAction
    data object IssueRecovery : MembershipAction
    data object HideRecovery : MembershipAction
    class Recover(val code: String, val name: String) : MembershipAction
}

/** Independently testable owner of loading, validation and server results. */
class MembershipController(private val source: MembershipSource, private val scope: CoroutineScope) {
    private val mutableState = MutableStateFlow(MembershipUiState(configured = source.configured))
    val state = mutableState.asStateFlow()

    val recoveryConfigured = source.recoveryConfigured

    fun onAction(action: MembershipAction) {
        if (action == MembershipAction.HideRecovery) {
            mutableState.value = state.value.copy(recoveryCode = null)
            return
        }
        if (state.value.loading) return
        if (action == MembershipAction.IssueRecovery || action is MembershipAction.Recover) {
            onRecovery(action)
            return
        }
        if (!source.configured) {
            mutableState.value = MembershipUiState(false, error = MembershipError.UNAVAILABLE)
            return
        }
        if (action is MembershipAction.PrepareProfile && state.value.membership?.status != "active") {
            mutableState.value = state.value.copy(error = MembershipError.NOT_ACTIVE, profileSaved = false)
            return
        }
        if (action is MembershipAction.PrepareProfile && (action.name.isBlank() || action.name.length > 100)) {
            mutableState.value = state.value.copy(error = MembershipError.PROFILE_UNAVAILABLE, profileSaved = false)
            return
        }
        if (action is MembershipAction.ChangeRoute) {
            val previous = state.value
            if (previous.savedRoute != action.expected) return
            mutableState.value = MembershipUiState(true, loading = true)
            scope.launch {
                try {
                    val route = source.changeSavedRoute(action.expected)
                    mutableState.value = MembershipUiState(true, membership = previous.membership,
                        savedRoute = route, offlineChoice = true)
                } catch (error: MembershipException) {
                    mutableState.value = MembershipUiState(true, error = error.reason)
                }
            }
            return
        }
        val redemption = action as? MembershipAction.Redeem
        val profileName = redemption?.profileName ?: (action as? MembershipAction.RefreshProfile)?.name
        if (profileName != null && (profileName.isBlank() || profileName.length > 100)) {
            mutableState.value = state.value.copy(error = MembershipError.PROFILE_UNAVAILABLE, profileSaved = false)
            return
        }
        val key = redemption?.key?.trim()?.uppercase(Locale.ROOT)
        if (key != null && !Regex("JOKER-[A-F0-9]{48}").matches(key)) {
            mutableState.value = state.value.copy(error = MembershipError.INVALID_KEY)
            return
        }
        // Do not present cached remaining days as a fresh server-verified entitlement.
        mutableState.value = MembershipUiState(true, loading = true)
        scope.launch {
            try {
                val membership = if (action is MembershipAction.PrepareProfile) source.prepareProfile(action.name) else source.fetch(key)
                if (profileName != null && membership.status == "active") {
                    // Refresh the complete authenticated profile, not only the remaining days.
                    // If retrieval fails, preserve the confirmed entitlement and existing profile.
                    // Neither refresh nor retry requires another voucher.
                    try {
                        val prepared = source.prepareProfile(profileName)
                        mutableState.value = MembershipUiState(true, membership = prepared,
                            profileSaved = prepared.status == "active")
                    } catch (error: MembershipException) {
                        // A newer explicit rejection supersedes the first status response.
                        val confirmed = membership.takeUnless { error.reason == MembershipError.NOT_ACTIVE }
                        mutableState.value = MembershipUiState(true, membership = confirmed,
                            error = error.reason)
                    }
                } else {
                    mutableState.value = MembershipUiState(true, membership = membership,
                        profileSaved = action is MembershipAction.PrepareProfile && membership.status == "active")
                }
            } catch (error: CancellationException) {
                throw error
            } catch (error: MembershipException) {
                mutableState.value = MembershipUiState(true, error = error.reason)
            }
            showSavedRoute()
        }
    }

    private suspend fun showSavedRoute() {
        val settled = state.value
        if (settled.error == MembershipError.NOT_ACTIVE || settled.error == MembershipError.STORAGE ||
            (settled.membership != null && settled.membership.status != "active")) return
        val route = source.savedRoute() ?: return
        mutableState.compareAndSet(settled, settled.copy(savedRoute = route))
    }

    private fun onRecovery(action: MembershipAction) {
        val previous = state.value.copy(recoveryCode = null)
        if (!recoveryConfigured) {
            mutableState.value = previous.copy(error = MembershipError.RECOVERY_UNAVAILABLE)
            return
        }
        val recovery = action as? MembershipAction.Recover
        val code = recovery?.code?.trim()?.uppercase(Locale.ROOT)
        if ((recovery == null && previous.membership?.status != "active") ||
            (recovery != null && (previous.membership?.status != "inactive" ||
                code == null || !Regex("JOKER-R-[A-F0-9]{64}").matches(code) ||
                recovery.name.isBlank() || recovery.name.length > 100))) {
            mutableState.value = previous.copy(error = MembershipError.RECOVERY_UNAVAILABLE)
            return
        }
        mutableState.value = MembershipUiState(true, loading = true)
        scope.launch {
            try {
                if (recovery == null) {
                    val secret = source.issueRecoveryCode()
                    mutableState.value = previous.copy(error = null, recoveryCode = RecoverySecret(secret))
                } else {
                    val membership = try {
                        source.recover(requireNotNull(code))
                    } catch (error: MembershipException) {
                        // A transfer can commit before a response is lost. Reconcile with
                        // the destination credential, never redeem another voucher.
                        val observed = source.fetch()
                        if (observed.status != "active") throw error
                        observed
                    }
                    if (membership.status != "active") throw MembershipException(MembershipError.RECOVERY_UNAVAILABLE)
                    try {
                        val prepared = source.prepareProfile(recovery.name)
                        mutableState.value = MembershipUiState(true, membership = prepared,
                            profileSaved = prepared.status == "active")
                    } catch (error: MembershipException) {
                        mutableState.value = MembershipUiState(true, membership = membership, error = error.reason)
                    }
                }
            } catch (error: CancellationException) {
                throw error
            } catch (error: MembershipException) {
                mutableState.value = MembershipUiState(true, error = error.reason)
            }
        }
    }
}

class MembershipViewModel : ViewModel() {
    private val controller = MembershipController(MembershipRepository(), viewModelScope)
    val state = controller.state
    val recoveryConfigured = controller.recoveryConfigured
    fun onAction(action: MembershipAction) = controller.onAction(action)
}
