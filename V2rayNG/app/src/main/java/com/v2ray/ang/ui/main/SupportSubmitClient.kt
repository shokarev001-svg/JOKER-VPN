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
import com.google.gson.JsonObject
import com.google.gson.JsonParser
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
    fun json(): String = JsonObject().apply {
        addProperty("app_version_code", versionCode)
        addProperty("android_api", androidApi)
        addProperty("problem", problem.name)
        addProperty("profile_present", profilePresent)
        addProperty("service_running", serviceRunning)
        addProperty("local_check", check.name)
    }.toString()
}

private fun parseSupportObject(response: String): JsonObject = try {
    JsonParser.parseString(response).asJsonObject
} catch (_: RuntimeException) {
    throw IOException("Invalid support response")
}

private fun JsonObject.strictString(name: String): String? =
    get(name)?.takeIf { it.isJsonPrimitive && it.asJsonPrimitive.isString }?.asString

internal fun parseSupportTicket(success: Boolean, response: String): String {
    if (!success) throw IOException("Support request failed")
    val json = parseSupportObject(response)
    val ticket = json.strictString("ticket")
    if (json.strictString("status") != "new" || ticket == null || !Regex("[0-9a-f]{24}").matches(ticket)) {
        throw IOException("Invalid support response")
    }
    return ticket
}

internal fun parseSupportStatus(success: Boolean, response: String, expectedTicket: String): String {
    if (!success) throw IOException("Support status failed")
    val json = parseSupportObject(response)
    val status = json.strictString("status")
    if (!Regex("[0-9a-f]{24}").matches(expectedTicket) ||
        json.strictString("ticket") != expectedTicket || status == null || status !in setOf("new", "resolved")) {
        throw IOException("Invalid support status")
    }
    return status
}

internal enum class SupportReply { CHECK_SUBSCRIPTION, CHECK_CONNECTION, INVESTIGATING, RETRY_TEST }
internal data class TicketDetails(val status: String, val reply: SupportReply?)

internal fun parseTicketDetails(success: Boolean, response: String, expectedTicket: String): TicketDetails {
    val status = parseSupportStatus(success, response, expectedTicket)
    val json = parseSupportObject(response)
    val reply = if (json.has("reply")) {
        SupportReply.entries.firstOrNull { it.name == json.strictString("reply") }
            ?: throw IOException("Invalid support reply")
    } else null
    return TicketDetails(status, reply)
}

internal class SupportSubmitClient {
    // Reuse the trusted activation origin only. Never accept a URL from a report or user input.
    private val base = BuildConfig.JOKER_ACTIVATION_URL.trimEnd('/')
    val configured = BuildConfig.JOKER_SUPPORT_ENABLED && base.startsWith("https://")
    private val http = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS).readTimeout(15, TimeUnit.SECONDS)
        .callTimeout(20, TimeUnit.SECONDS).followRedirects(false).followSslRedirects(false)
        .retryOnConnectionFailure(false).build()

    suspend fun status(ticket: String): TicketDetails = withContext(Dispatchers.IO) {
        if (!configured || !Regex("[0-9a-f]{24}").matches(ticket)) throw IOException("Support disabled or invalid ticket")
        val token = MmkvManager.getOrCreateMembershipToken()
        val request = Request.Builder().url(base + "/v1/support/status")
            .header("Authorization", "Bearer $token")
            .post(JsonObject().apply { addProperty("ticket", ticket) }.toString().toRequestBody("application/json".toMediaType())).build()
        val (success, response) = MembershipRepository().awaitResponse(http.newCall(request))
        parseTicketDetails(success, response, ticket)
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
