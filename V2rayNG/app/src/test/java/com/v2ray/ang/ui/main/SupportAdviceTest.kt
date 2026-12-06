package com.v2ray.ang.ui.main

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

class SupportAdviceTest {
    @Test fun recommendationsFollowLocalStateOnly() {
        val c = SupportProblem.CONNECTION
        val s = SupportCheck.DISCONNECTED
        assertEquals(SupportAdvice.CHECK_SUBSCRIPTION, supportAdvice(SupportProblem.SUBSCRIPTION, false, false, s))
        assertEquals(SupportAdvice.PREPARE_PROFILE, supportAdvice(c, false, false, s))
        assertEquals(SupportAdvice.CONNECT, supportAdvice(c, true, false, s))
        assertEquals(SupportAdvice.WAIT_FOR_TEST, supportAdvice(c, true, true, SupportCheck.TESTING))
        assertEquals(SupportAdvice.TEST_CONNECTION, supportAdvice(c, true, true, SupportCheck.RUNNING))
        assertEquals(SupportAdvice.COMPARE_NETWORK, supportAdvice(SupportProblem.SPEED, true, true, SupportCheck.RUNNING))
        assertEquals(SupportAdvice.CONTACT_SUPPORT, supportAdvice(SupportProblem.OTHER, true, true, s))
    }
}
