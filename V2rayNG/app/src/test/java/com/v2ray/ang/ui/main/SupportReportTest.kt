package com.v2ray.ang.ui.main

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class SupportReportTest {
    @Test fun onlyAllowedFieldsAreEmitted() {
        val report = buildSupportReport(10, 34, SupportProblem.CONNECTION, true, false, SupportCheck.DISCONNECTED)
        assertEquals(listOf(
            "JOKER VPN support report v1",
            "app_version_code=10",
            "android_api=34",
            "problem=CONNECTION",
            "profile_present=true",
            "service_running=false",
            "local_check=DISCONNECTED",
            "vpn_handshake_verified=unknown"
        ), report.lines())
    }

    @Test fun runningServiceNeverClaimsVerifiedHandshake() {
        for (problem in SupportProblem.entries) {
            for (check in SupportCheck.entries) {
                val report = buildSupportReport(10, 34, problem, true, true, check)
                assertTrue(report.contains("vpn_handshake_verified=unknown"))
                assertEquals(8, report.lines().size)
            }
        }
    }
}
