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

@Composable
internal fun JokerSupportDialog(state: MainUiState, onDismiss: () -> Unit) {
    var problem by remember { mutableStateOf(SupportProblem.CONNECTION) }
    val context = LocalContext.current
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
        onDismissRequest = onDismiss,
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
                        RadioButton(selected = option == problem, onClick = { problem = option })
                        TextButton(onClick = { problem = option }) { Text(stringResource(label)) }
                    }
                }
                Text(report, style = MaterialTheme.typography.bodySmall)
            }
        },
        confirmButton = {
            TextButton(onClick = {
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
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.acc_back)) } },
    )
}
