package com.v2ray.ang.ui.main

/** Explicit allowlist. Do not pass server names, raw errors, URLs, identifiers or logs. */
internal enum class SupportProblem { CONNECTION, SPEED, SUBSCRIPTION, OTHER }
internal enum class SupportCheck { DISCONNECTED, RUNNING, TESTING, TEST_FINISHED }

internal fun buildSupportReport(
    versionCode: Int,
    androidApi: Int,
    problem: SupportProblem,
    profilePresent: Boolean,
    serviceRunning: Boolean,
    check: SupportCheck,
): String = listOf(
    "JOKER VPN support report v1",
    "app_version_code=$versionCode",
    "android_api=$androidApi",
    "problem=${problem.name}",
    "profile_present=$profilePresent",
    "service_running=$serviceRunning",
    "local_check=${check.name}",
    "vpn_handshake_verified=unknown",
).joinToString("\n")
