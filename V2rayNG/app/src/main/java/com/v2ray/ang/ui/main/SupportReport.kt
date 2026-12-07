package com.v2ray.ang.ui.main

/** Explicit allowlist. Do not pass server names, raw errors, URLs, identifiers or logs. */
internal enum class SupportProblem { CONNECTION, SPEED, SUBSCRIPTION, OTHER }
internal enum class SupportCheck { DISCONNECTED, RUNNING, TESTING, TEST_FINISHED }

/** Evidence from the existing core delay test, not a cryptographic handshake check. */
internal enum class SupportCoreOutcome { NOT_CHECKED, SUCCESS, FAILED }
internal enum class SupportIpLookup { NOT_CHECKED, AVAILABLE, UNAVAILABLE }

internal data class SupportCoreEvidence(
    val outcome: SupportCoreOutcome = SupportCoreOutcome.NOT_CHECKED,
    val ipLookup: SupportIpLookup = SupportIpLookup.NOT_CHECKED,
)

internal fun supportCoreEvidence(serviceRunning: Boolean, check: SupportCheck,
                                 delayMillis: Long?, ipAvailable: Boolean): SupportCoreEvidence {
    if (!serviceRunning || check != SupportCheck.TEST_FINISHED || delayMillis == null) {
        return SupportCoreEvidence()
    }
    if (delayMillis < 0) return SupportCoreEvidence(SupportCoreOutcome.FAILED)
    return SupportCoreEvidence(SupportCoreOutcome.SUCCESS,
        if (ipAvailable) SupportIpLookup.AVAILABLE else SupportIpLookup.UNAVAILABLE)
}

internal fun buildSupportReport(
    versionCode: Int,
    androidApi: Int,
    problem: SupportProblem,
    profilePresent: Boolean,
    serviceRunning: Boolean,
    check: SupportCheck,
    evidence: SupportCoreEvidence = SupportCoreEvidence(),
): String = listOf(
    "JOKER VPN support report v2",
    "app_version_code=$versionCode",
    "android_api=$androidApi",
    "problem=${problem.name}",
    "profile_present=$profilePresent",
    "service_running=$serviceRunning",
    "local_check=${check.name}",
    "core_test_result=${evidence.outcome.name}",
    "external_ip_lookup=${evidence.ipLookup.name}",
    "vpn_handshake_verified=unknown",
).joinToString("\n")
