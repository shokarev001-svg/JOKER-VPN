package com.v2ray.ang.ui.main

import android.content.ActivityNotFoundException
import android.content.Intent
import android.os.Build
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.v2ray.ang.BuildConfig
import com.v2ray.ang.R
import com.v2ray.ang.extension.toast
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch

@Composable
internal fun JokerSupportDialog(state: MainUiState, onDismiss: () -> Unit) {
    var problem by remember { mutableStateOf(SupportProblem.CONNECTION) }
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val client = remember { SupportSubmitClient() }
    var sending by remember { mutableStateOf(false) }
    var ticket by remember { mutableStateOf<String?>(null) }
    var failure by remember { mutableStateOf(false) }
    val check = when (state.status) {
        MainStatus.Disconnected -> SupportCheck.DISCONNECTED
        MainStatus.Connected -> SupportCheck.RUNNING
        MainStatus.Testing, is MainStatus.TestProgress -> SupportCheck.TESTING
        is MainStatus.ConnectionTest -> SupportCheck.TEST_FINISHED
    }
    val report = buildSupportReport(BuildConfig.VERSION_CODE, Build.VERSION.SDK_INT,
        problem, !state.selectedGuid.isNullOrEmpty(), state.isRunning, check)
    val shareTitle = stringResource(R.string.joker_support_share)
    AlertDialog(
        onDismissRequest = { if (!sending) onDismiss() },
        title = { Text(stringResource(R.string.joker_support_title)) },
        text = {
            Column(Modifier.heightIn(max = 440.dp).verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(stringResource(R.string.joker_support_notice))
                SupportProblem.entries.forEach { option ->
                    val label = when (option) {
                        SupportProblem.CONNECTION -> R.string.joker_support_connection
                        SupportProblem.SPEED -> R.string.joker_support_speed
                        SupportProblem.SUBSCRIPTION -> R.string.joker_support_subscription
                        SupportProblem.OTHER -> R.string.joker_support_other
                    }
                    Row {
                        RadioButton(selected = option == problem, enabled = !sending && ticket == null, onClick = { problem = option })
                        TextButton(enabled = !sending && ticket == null, onClick = { problem = option }) { Text(stringResource(label)) }
                    }
                }
                Text(report, style = MaterialTheme.typography.bodySmall)
                if (client.configured && ticket == null) {
                    Text(stringResource(R.string.joker_support_direct_notice))
                    Button(enabled = !sending && !failure, onClick = {
                        sending = true
                        val payload = SupportPayload(BuildConfig.VERSION_CODE, Build.VERSION.SDK_INT,
                            problem, !state.selectedGuid.isNullOrEmpty(), state.isRunning, check)
                        scope.launch {
                            try {
                                ticket = client.submit(payload)
                            } catch (error: CancellationException) {
                                throw error
                            } catch (_: Exception) {
                                failure = true
                            } finally {
                                sending = false
                            }
                        }
                    }) { Text(stringResource(R.string.joker_support_direct_send)) }
                }
                if (sending) CircularProgressIndicator()
                ticket?.let { Text(stringResource(R.string.joker_support_ticket, it)) }
                if (failure) Text(stringResource(R.string.joker_support_direct_failed),
                    color = MaterialTheme.colorScheme.error)
            }
        },
        confirmButton = {
            TextButton(enabled = !sending, onClick = {
                try {
                    val send = Intent(Intent.ACTION_SEND).apply {
                        type = "text/plain"
                        putExtra(Intent.EXTRA_TEXT, report)
                    }
                    context.startActivity(Intent.createChooser(send, shareTitle))
                } catch (_: ActivityNotFoundException) {
                    context.toast(R.string.toast_failure)
                }
            }) { Text(shareTitle) }
        },
        dismissButton = { TextButton(enabled = !sending, onClick = onDismiss) { Text(stringResource(R.string.acc_back)) } },
    )
}
