package com.v2ray.ang.ui.main

import org.json.JSONObject
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class SupportSubmitTest {
    @Test fun exactServerContract() {
        val json = JSONObject(SupportPayload(10, 34, SupportProblem.SPEED, true, false,
            SupportCheck.DISCONNECTED).json())
        assertEquals(setOf("app_version_code", "android_api", "problem", "profile_present",
            "service_running", "local_check"), json.keys().asSequence().toSet())
        assertEquals("SPEED", json.getString("problem"))
        assertTrue(json.getBoolean("profile_present"))
        assertFalse(json.getBoolean("service_running"))
    }

    @Test fun ticketValidation() {
        val ticket = "a".repeat(24)
        val good = """{"ticket":"$ticket","status":"new"}"""
        assertEquals(ticket, parseSupportTicket(true, good))
        assertThrows(java.io.IOException::class.java) { parseSupportTicket(false, good) }
        assertThrows(java.io.IOException::class.java) {
            parseSupportTicket(true, """{"ticket":"$ticket","status":"resolved"}""")
        }
        assertThrows(java.io.IOException::class.java) {
            parseSupportTicket(true, """{"ticket":"<bad>","status":"new"}""")
        }
    }
}
