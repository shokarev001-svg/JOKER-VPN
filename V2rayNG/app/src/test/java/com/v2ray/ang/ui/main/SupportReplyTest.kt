package com.v2ray.ang.ui.main

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class SupportReplyTest {
    @Test fun validatesReplyAndLegacyResponses() {
        val ticket = "a".repeat(24)
        assertNull(parseTicketDetails(true, """{"ticket":"$ticket","status":"new"}""", ticket).reply)
        assertEquals(SupportReply.INVESTIGATING,
            parseTicketDetails(true, """{"ticket":"$ticket","status":"new","reply":"INVESTIGATING"}""", ticket).reply)
        assertThrows(java.io.IOException::class.java) {
            parseTicketDetails(true, """{"ticket":"$ticket","status":"new","reply":"arbitrary"}""", ticket)
        }
    }
}
