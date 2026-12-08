package com.v2ray.ang.ui.membership

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.v2ray.ang.handler.Membership
import com.v2ray.ang.handler.MembershipError
import com.v2ray.ang.handler.MembershipException
import com.v2ray.ang.handler.MembershipRepository
import com.v2ray.ang.handler.MembershipSource
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import java.util.Locale

data class MembershipUiState(
    val configured: Boolean,
    val loading: Boolean = false,
    val membership: Membership? = null,
    val error: MembershipError? = null,
    val profileSaved: Boolean = false,
)

sealed interface MembershipAction {
    data object Refresh : MembershipAction
    data class Redeem(val key: String, val profileName: String? = null) : MembershipAction
    data class PrepareProfile(val name: String) : MembershipAction
}

/** Independently testable owner of loading, validation and server results. */
class MembershipController(private val source: MembershipSource, private val scope: CoroutineScope) {
    private val mutableState = MutableStateFlow(MembershipUiState(configured = source.configured))
    val state = mutableState.asStateFlow()

    fun onAction(action: MembershipAction) {
        if (state.value.loading) return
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
        val redemption = action as? MembershipAction.Redeem
        val profileName = redemption?.profileName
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
                if (redemption != null && profileName != null && membership.status == "active") {
                    // Redemption and profile retrieval are separate requests. A profile failure
                    // must not conceal a successful redemption or require another voucher.
                    try {
                        val prepared = source.prepareProfile(profileName)
                        mutableState.value = MembershipUiState(true, membership = prepared,
                            profileSaved = prepared.status == "active")
                    } catch (error: MembershipException) {
                        mutableState.value = MembershipUiState(true, membership = membership,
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
        }
    }
}

class MembershipViewModel : ViewModel() {
    private val controller = MembershipController(MembershipRepository(), viewModelScope)
    val state = controller.state
    fun onAction(action: MembershipAction) = controller.onAction(action)
}
