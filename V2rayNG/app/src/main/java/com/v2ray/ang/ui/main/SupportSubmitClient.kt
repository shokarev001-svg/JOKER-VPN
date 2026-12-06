package com.v2ray.ang.ui.main

import com.v2ray.ang.BuildConfig
import com.v2ray.ang.handler.MembershipRepository
import com.v2ray.ang.handler.MmkvManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.io.IOException
import java.util.concurrent.TimeUnit

internal data class SupportPayload(
    val versionCode: Int,
    val androidApi: Int,
    val problem: SupportProblem,
    val profilePresent: Boolean,
    val serviceRunning: Boolean,
    val check: SupportCheck,
) {
    fun json(): String = JSONObject()
        .put("app_version_code", versionCode)
        .put("android_api", androidApi)
        .put("problem", problem.name)
        .put("profile_present", profilePresent)
        .put("service_running", serviceRunning)
        .put("local_check", check.name)
        .toString()
}

internal fun parseSupportTicket(success: Boolean, response: String): String {
    if (!success) throw IOException("Support request failed")
    val json = JSONObject(response)
    val ticket = json.optString("ticket")
    if (json.optString("status") != "new" || !Regex("[0-9a-f]{24}").matches(ticket)) {
        throw IOException("Invalid support response")
    }
    return ticket
}

internal fun parseSupportStatus(success: Boolean, response: String, expectedTicket: String): String {
    if (!success) throw IOException("Support status failed")
    val json = JSONObject(response)
    val status = json.optString("status")
    if (!Regex("[0-9a-f]{24}").matches(expectedTicket) ||
        json.optString("ticket") != expectedTicket || status !in setOf("new", "resolved")) {
        throw IOException("Invalid support status")
    }
    return status
}

internal class SupportSubmitClient {
    // Reuse the trusted activation origin only. Never accept a URL from a report or user input.
    private val base = BuildConfig.JOKER_ACTIVATION_URL.trimEnd('/')
    val configured = BuildConfig.JOKER_SUPPORT_ENABLED && base.startsWith("https://")
    private val http = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS).readTimeout(15, TimeUnit.SECONDS)
        .callTimeout(20, TimeUnit.SECONDS).followRedirects(false).followSslRedirects(false)
        .retryOnConnectionFailure(false).build()

    suspend fun status(ticket: String): String = withContext(Dispatchers.IO) {
        if (!configured || !Regex("[0-9a-f]{24}").matches(ticket)) throw IOException("Support disabled or invalid ticket")
        val token = MmkvManager.getOrCreateMembershipToken()
        val request = Request.Builder().url(base + "/v1/support/status")
            .header("Authorization", "Bearer $token")
            .post(JSONObject().put("ticket", ticket).toString().toRequestBody("application/json".toMediaType())).build()
        val (success, response) = MembershipRepository().awaitResponse(http.newCall(request))
        parseSupportStatus(success, response, ticket)
    }

    suspend fun submit(payload: SupportPayload): String = withContext(Dispatchers.IO) {
        if (!configured) throw IOException("Support disabled")
        val token = MmkvManager.getOrCreateMembershipToken()
        val request = Request.Builder().url(base + "/v1/support")
            .header("Authorization", "Bearer $token")
            .post(payload.json().toRequestBody("application/json".toMediaType())).build()
        // Existing cancellable HTTP response reader; bounded response and no raw logging.
        val (success, response) = MembershipRepository().awaitResponse(http.newCall(request))
        parseSupportTicket(success, response)
    }
}
