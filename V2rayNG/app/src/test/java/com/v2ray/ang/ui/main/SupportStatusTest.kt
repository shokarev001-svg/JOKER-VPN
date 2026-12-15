package com.v2ray.ang.ui.main

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class SupportStatusTest {
    @Test fun validatesOwnerResponseContract() {
        val ticket = "a".repeat(24)
        for (status in listOf("new", "resolved")) {
            assertEquals(status, parseSupportStatus(true, """{"ticket":"$ticket","status":"$status"}""", ticket))
        }
        assertThrows(java.io.IOException::class.java) {
            parseSupportStatus(true, """{"ticket":"${"b".repeat(24)}","status":"new"}""", ticket)
        }
        assertThrows(java.io.IOException::class.java) {
            parseSupportStatus(true, """{"ticket":"$ticket","status":"unknown"}""", ticket)
        }
        assertThrows(java.io.IOException::class.java) {
            parseSupportStatus(false, "{}", ticket)
        }
    }
}
