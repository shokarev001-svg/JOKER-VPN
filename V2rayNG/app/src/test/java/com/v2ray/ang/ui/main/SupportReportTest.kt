package com.v2ray.ang.ui.main

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class SupportReportTest {
    @Test fun onlyAllowedFieldsAreEmitted() {
        val report = buildSupportReport(10, 34, SupportProblem.CONNECTION, true, false, SupportCheck.DISCONNECTED)
        assertEquals(listOf(
            "JOKER VPN support report v2",
            "app_version_code=10",
            "android_api=34",
            "problem=CONNECTION",
            "profile_present=true",
            "service_running=false",
            "local_check=DISCONNECTED",
            "core_test_result=NOT_CHECKED",
            "external_ip_lookup=NOT_CHECKED",
            "vpn_handshake_verified=unknown"
        ), report.lines())
    }

    @Test fun runningServiceNeverClaimsVerifiedHandshake() {
        for (problem in SupportProblem.entries) {
            for (check in SupportCheck.entries) {
                val report = buildSupportReport(10, 34, problem, true, true, check)
                assertTrue(report.contains("vpn_handshake_verified=unknown"))
                assertEquals(10, report.lines().size)
            }
        }
    }
    @Test fun evidenceIsConservativeWhenDisconnectedOrTesting() {
        for (check in SupportCheck.entries) {
            assertEquals(SupportCoreEvidence(), supportCoreEvidence(false, check, 25, true))
            if (check != SupportCheck.TEST_FINISHED) {
                assertEquals(SupportCoreEvidence(), supportCoreEvidence(true, check, 25, true))
            }
        }
        assertEquals(SupportCoreEvidence(), supportCoreEvidence(true, SupportCheck.TEST_FINISHED, null, true))
    }

    @Test fun distinguishesCoreFailureFromSuccessfulTestAndIpLookup() {
        val check = SupportCheck.TEST_FINISHED
        assertEquals(SupportCoreEvidence(SupportCoreOutcome.FAILED),
            supportCoreEvidence(true, check, -1, true))
        assertEquals(SupportCoreEvidence(SupportCoreOutcome.SUCCESS, SupportIpLookup.UNAVAILABLE),
            supportCoreEvidence(true, check, 0, false))
        val evidence = supportCoreEvidence(true, check, 25, true)
        val report = buildSupportReport(10, 34, SupportProblem.OTHER, true, true, check, evidence)
        assertTrue(report.contains("core_test_result=SUCCESS"))
        assertTrue(report.contains("external_ip_lookup=AVAILABLE"))
        assertTrue(report.contains("vpn_handshake_verified=unknown"))
        assertFalse(report.contains("25"))
    }
}
