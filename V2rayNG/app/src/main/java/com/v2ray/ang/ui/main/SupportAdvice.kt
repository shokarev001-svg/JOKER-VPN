package com.v2ray.ang.ui.main

/** Deterministic recommendations, not a network diagnosis or an AI model. */
internal enum class SupportAdvice {
    CHECK_SUBSCRIPTION, PREPARE_PROFILE, CONNECT, WAIT_FOR_TEST, TEST_CONNECTION,
    COMPARE_NETWORK, CONTACT_SUPPORT
}

internal fun supportAdvice(problem: SupportProblem, hasProfile: Boolean, running: Boolean,
                           check: SupportCheck): SupportAdvice = when {
    problem == SupportProblem.SUBSCRIPTION -> SupportAdvice.CHECK_SUBSCRIPTION
    problem == SupportProblem.OTHER -> SupportAdvice.CONTACT_SUPPORT
    !hasProfile && !running -> SupportAdvice.PREPARE_PROFILE
    !running -> SupportAdvice.CONNECT
    check == SupportCheck.TESTING -> SupportAdvice.WAIT_FOR_TEST
    problem == SupportProblem.SPEED -> SupportAdvice.COMPARE_NETWORK
    else -> SupportAdvice.TEST_CONNECTION
}
