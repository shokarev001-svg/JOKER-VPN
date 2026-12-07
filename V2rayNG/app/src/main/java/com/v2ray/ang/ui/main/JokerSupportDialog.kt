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
    val ticketStore = remember(context) { SupportTicketStore(context) }
    var ticket by remember { mutableStateOf(ticketStore.read()) }
    var ticketStatus by remember { mutableStateOf<String?>(null) }
    var reply by remember { mutableStateOf<SupportReply?>(null) }
    var statusFailure by remember { mutableStateOf(false) }
    var storageFailure by remember { mutableStateOf(false) }
    var failure by remember { mutableStateOf(false) }
    val check = when (state.status) {
        MainStatus.Disconnected -> SupportCheck.DISCONNECTED
        MainStatus.Connected -> SupportCheck.RUNNING
        MainStatus.Testing, is MainStatus.TestProgress -> SupportCheck.TESTING
        is MainStatus.ConnectionTest -> SupportCheck.TEST_FINISHED
    }
    val result = (state.status as? MainStatus.ConnectionTest)?.result
    val evidence = supportCoreEvidence(state.isRunning, check, result?.delayMillis,
        !result?.ipAddress.isNullOrBlank())
    val report = buildSupportReport(BuildConfig.VERSION_CODE, Build.VERSION.SDK_INT,
        problem, !state.selectedGuid.isNullOrEmpty(), state.isRunning, check, evidence)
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
                Text(stringResource(R.string.joker_support_advice_title),
                    style = MaterialTheme.typography.titleSmall)
                val advice = supportAdvice(problem, !state.selectedGuid.isNullOrEmpty(), state.isRunning, check)
                Text(stringResource(when (advice) {
                    SupportAdvice.CHECK_SUBSCRIPTION -> R.string.joker_support_advice_subscription
                    SupportAdvice.PREPARE_PROFILE -> R.string.joker_support_advice_profile
                    SupportAdvice.CONNECT -> R.string.joker_support_advice_connect
                    SupportAdvice.WAIT_FOR_TEST -> R.string.joker_support_advice_wait
                    SupportAdvice.TEST_CONNECTION -> R.string.joker_support_advice_test
                    SupportAdvice.COMPARE_NETWORK -> R.string.joker_support_advice_network
                    SupportAdvice.CONTACT_SUPPORT -> R.string.joker_support_advice_contact
                }))
                Text(stringResource(R.string.joker_support_core_evidence_notice))
                Text(report, style = MaterialTheme.typography.bodySmall)
                if (client.configured && ticket == null) {
                    Text(stringResource(R.string.joker_support_direct_notice))
                    Button(enabled = !sending && !failure, onClick = {
                        sending = true
                        val payload = SupportPayload(BuildConfig.VERSION_CODE, Build.VERSION.SDK_INT,
                            problem, !state.selectedGuid.isNullOrEmpty(), state.isRunning, check)
                        scope.launch {
                            try {
                                val received = client.submit(payload)
                                ticket = received
                                ticketStatus = "new"
                                storageFailure = !ticketStore.save(received)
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
                ticket?.let { current ->
                    Text(stringResource(R.string.joker_support_ticket, current))
                    Text(stringResource(when (ticketStatus) {
                        "new" -> R.string.joker_support_status_new
                        "resolved" -> R.string.joker_support_status_resolved
                        else -> R.string.joker_support_status_unknown
                    }))
                    reply?.let { answer ->
                        Text(stringResource(R.string.joker_support_admin_reply), style = MaterialTheme.typography.titleSmall)
                        Text(stringResource(when (answer) {
                            SupportReply.CHECK_SUBSCRIPTION -> R.string.joker_support_advice_subscription
                            SupportReply.CHECK_CONNECTION -> R.string.joker_support_advice_test
                            SupportReply.INVESTIGATING -> R.string.joker_support_reply_investigating
                            SupportReply.RETRY_TEST -> R.string.joker_support_reply_retry
                        }))
                    }
                    if (client.configured) {
                        OutlinedButton(enabled = !sending, onClick = {
                            sending = true
                            statusFailure = false
                            ticketStatus = null
                            reply = null
                            scope.launch {
                                try {
                                    val details = client.status(current)
                                    ticketStatus = details.status
                                    reply = details.reply
                                } catch (error: CancellationException) {
                                    throw error
                                } catch (_: Exception) {
                                    statusFailure = true
                                } finally {
                                    sending = false
                                }
                            }
                        }) { Text(stringResource(R.string.joker_support_status_refresh)) }
                        if (ticketStatus == "resolved") {
                            OutlinedButton(enabled = !sending, onClick = {
                                if (ticketStore.clear()) {
                                    ticket = null
                                    ticketStatus = null
                                    reply = null
                                    failure = false
                                    statusFailure = false
                                    storageFailure = false
                                } else storageFailure = true
                            }) { Text(stringResource(R.string.joker_support_new_ticket)) }
                        }
                    }
                }
                if (statusFailure) Text(stringResource(R.string.joker_support_status_failed),
                    color = MaterialTheme.colorScheme.error)
                if (storageFailure) Text(stringResource(R.string.joker_support_storage_failed),
                    color = MaterialTheme.colorScheme.error)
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
