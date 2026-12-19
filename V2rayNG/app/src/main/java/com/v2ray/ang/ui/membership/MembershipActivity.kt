package com.v2ray.ang.ui.membership

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.viewModels
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.v2ray.ang.R
import com.v2ray.ang.handler.MembershipError
import com.v2ray.ang.handler.SavedRoute
import com.v2ray.ang.ui.base.BaseComponentActivity

class MembershipActivity : BaseComponentActivity() {
    private val model: MembershipViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (model.recoveryConfigured) window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
    }

    @Composable
    override fun ScreenContent() {
        val state by model.state.collectAsStateWithLifecycle()
        val owner = LocalLifecycleOwner.current
        val profileName = stringResource(R.string.joker_membership_profile_name)
        DisposableEffect(owner, profileName) {
            val observer = LifecycleEventObserver { _, event ->
                if (event == Lifecycle.Event.ON_RESUME) model.onAction(MembershipAction.RefreshProfile(profileName))
            }
            owner.lifecycle.addObserver(observer)
            onDispose { owner.lifecycle.removeObserver(observer) }
        }
        MembershipScreen(state, model.recoveryConfigured, model::onAction, ::finish) {
            // Only an explicit tap returns a connection request to the main activity.
            setResult(RESULT_OK)
            finish()
        }
    }
}

@Composable
private fun MembershipScreen(state: MembershipUiState, recoveryConfigured: Boolean, onAction: (MembershipAction) -> Unit, onBack: () -> Unit, onConnect: () -> Unit) {
    // A voucher is transient secret input, deliberately not written to saved-instance state.
    var key by remember { mutableStateOf("") }
    var recoveryInput by remember { mutableStateOf("") }
    var confirmIssue by remember { mutableStateOf(false) }
    var confirmRecovery by remember { mutableStateOf(false) }
    val profileName = stringResource(R.string.joker_membership_profile_name)
    if (confirmIssue) {
        AlertDialog(onDismissRequest = { confirmIssue = false },
            title = { Text(stringResource(R.string.joker_recovery_create)) },
            text = { Text(stringResource(R.string.joker_recovery_create_warning)) },
            confirmButton = { TextButton(onClick = { confirmIssue = false; onAction(MembershipAction.IssueRecovery) }) {
                Text(stringResource(R.string.joker_recovery_create))
            } },
            dismissButton = { TextButton(onClick = { confirmIssue = false }) { Text(stringResource(android.R.string.cancel)) } })
    }
    if (confirmRecovery) {
        AlertDialog(onDismissRequest = { confirmRecovery = false },
            title = { Text(stringResource(R.string.joker_recovery_restore)) },
            text = { Text(stringResource(R.string.joker_recovery_transfer_warning)) },
            confirmButton = { TextButton(onClick = {
                confirmRecovery = false
                val code = recoveryInput
                recoveryInput = ""
                onAction(MembershipAction.Recover(code, profileName))
            }) { Text(stringResource(R.string.joker_recovery_restore)) } },
            dismissButton = { TextButton(onClick = { confirmRecovery = false }) { Text(stringResource(android.R.string.cancel)) } })
    }
    Scaffold { padding ->
        Column(Modifier.fillMaxSize().padding(padding).consumeWindowInsets(padding)
            .imePadding().verticalScroll(rememberScrollState()).padding(24.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp)) {
            TextButton(onClick = onBack) { Text(stringResource(R.string.acc_back)) }
            Text(stringResource(R.string.joker_membership_title), style = MaterialTheme.typography.headlineMedium)
            if (state.loading) {
                CircularProgressIndicator()
                Text(stringResource(R.string.joker_membership_loading))
            }
            state.membership?.let { membership ->
                Text(stringResource(when (membership.status) {
                    "active" -> R.string.joker_membership_active
                    "expired" -> R.string.joker_membership_expired
                    else -> R.string.joker_membership_inactive
                }), style = MaterialTheme.typography.titleLarge)
                if (membership.status == "active") {
                    Text(stringResource(R.string.joker_membership_days, membership.remainingDays))
                    OutlinedButton(onClick = { onAction(MembershipAction.PrepareProfile(profileName)) },
                        enabled = !state.loading, modifier = Modifier.fillMaxWidth()) {
                        Text(stringResource(R.string.joker_membership_profile_add))
                    }
                }
            }
            state.savedRoute?.let { active ->
                Text(stringResource(if (active == SavedRoute.PRIMARY)
                    R.string.joker_saved_primary else R.string.joker_saved_standby))
                OutlinedButton(onClick = { onAction(MembershipAction.ChangeRoute(active)) },
                    enabled = !state.loading, modifier = Modifier.fillMaxWidth()) {
                    Text(stringResource(if (active == SavedRoute.PRIMARY)
                        R.string.joker_choose_standby else R.string.joker_choose_primary))
                }
            }
            if ((state.offlineChoice || state.profileSaved && state.membership?.status == "active") && !state.loading) {
                Text(stringResource(R.string.joker_membership_profile_saved, profileName))
                Button(onClick = onConnect, modifier = Modifier.fillMaxWidth()) {
                    Text(stringResource(R.string.joker_connect))
                }
            }
            state.error?.let { error ->
                Text(stringResource(when (error) {
                    MembershipError.UNAVAILABLE -> R.string.joker_membership_unavailable
                    MembershipError.INVALID_KEY -> R.string.joker_membership_invalid
                    MembershipError.USED_KEY -> R.string.joker_membership_used
                    MembershipError.EXPIRED_KEY -> R.string.joker_membership_key_expired
                    MembershipError.NETWORK -> R.string.joker_membership_network
                    MembershipError.PROFILE_UNAVAILABLE -> R.string.joker_membership_profile_unavailable
                    MembershipError.NOT_ACTIVE -> R.string.joker_membership_profile_inactive
                    MembershipError.STORAGE -> R.string.joker_membership_profile_storage
                    MembershipError.RECOVERY_UNAVAILABLE -> R.string.joker_recovery_unavailable
                }), color = MaterialTheme.colorScheme.error)
            }
            if (recoveryConfigured) {
                if (state.membership?.status == "active") {
                    OutlinedButton(onClick = { confirmIssue = true }, enabled = !state.loading,
                        modifier = Modifier.fillMaxWidth()) { Text(stringResource(R.string.joker_recovery_create)) }
                    state.recoveryCode?.let { secret ->
                        Text(stringResource(R.string.joker_recovery_save_warning))
                        Text(secret.value, style = MaterialTheme.typography.bodyMedium)
                        TextButton(onClick = { onAction(MembershipAction.HideRecovery) }) {
                            Text(stringResource(R.string.joker_recovery_hide))
                        }
                    }
                } else if (state.membership?.status == "inactive") {
                    OutlinedTextField(value = recoveryInput,
                        onValueChange = { if (it.length <= 96) recoveryInput = it },
                        label = { Text(stringResource(R.string.joker_recovery_input)) },
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Characters),
                        enabled = !state.loading, singleLine = true, modifier = Modifier.fillMaxWidth())
                    Button(onClick = { confirmRecovery = true },
                        enabled = !state.loading && recoveryInput.isNotBlank(),
                        modifier = Modifier.fillMaxWidth()) { Text(stringResource(R.string.joker_recovery_restore)) }
                }
            }
            OutlinedTextField(value = key, onValueChange = { if (it.length <= 128) key = it },
                label = { Text(stringResource(R.string.joker_membership_key)) },
                visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Characters),
                enabled = state.configured && !state.loading, singleLine = true, modifier = Modifier.fillMaxWidth())
            Button(onClick = { onAction(MembershipAction.Redeem(key, profileName)) },
                enabled = state.configured && !state.loading, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(R.string.joker_membership_redeem))
            }
            OutlinedButton(onClick = { onAction(MembershipAction.RefreshProfile(profileName)) },
                enabled = state.configured && !state.loading, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(R.string.joker_membership_refresh))
            }
            Text(stringResource(R.string.joker_membership_hint), style = MaterialTheme.typography.bodySmall)
        }
    }
}
