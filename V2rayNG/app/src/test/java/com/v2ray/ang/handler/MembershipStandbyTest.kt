package com.v2ray.ang.handler

import com.google.gson.JsonParser
import com.v2ray.ang.ui.membership.MembershipAction
import com.v2ray.ang.ui.membership.MembershipController
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancel
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class MembershipStandbyTest {
    private val pin = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"
    private val primary = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
    private val id = "38394759-4033-4abc-8fc0-148c67c839a0"
    private val response = """{"server_time":1000,"expires_at":865000,"status":"active","remaining_days":10,
        "vpn":{"schema":1,"host":"8.8.8.8","port":443,"id":"$id","public_key":"$primary",
        "security":"reality","network":"tcp","short_id":"ab","sni":"one.example","flow":""},
        "standby":{"schema":1,"host":"1.1.1.1","port":443,"public_key":"$pin",
        "security":"reality","network":"tcp","short_id":"cd","sni":"two.example","flow":"xtls-rprx-vision"}}"""

    private fun stored(text: String = response): String {
        val result = MembershipPayload.parse(text, true, "JOKER", pin)
        return checkNotNull(result.pair).encode(checkNotNull(result.profile), SavedRoute.PRIMARY)
    }

    @Test fun offlineRoundTripRetainsOneCredentialAndRestoresAllFields() {
        val initial = stored()
        val saved = checkNotNull(StandbyPair.read(initial, pin, 1000))
        val other = saved.change(SavedRoute.PRIMARY)
        assertEquals(1, Regex(id).findAll(other).count())
        val config = checkNotNull(StandbyPair.resolve(other, pin, 1001))
        assertEquals("1.1.1.1", config.server)
        assertEquals("two.example", config.sni)
        assertEquals("cd", config.shortId)
        assertEquals("xtls-rprx-vision", config.flow)
        assertEquals(pin, config.publicKey)
        assertTrue(config.password == id)
        val reopened = checkNotNull(StandbyPair.read(other, pin, 1002))
        assertThrows(IllegalArgumentException::class.java) { reopened.change(SavedRoute.PRIMARY) }
        assertEquals(initial, reopened.change(SavedRoute.STANDBY))
    }

    @Test fun oldServerAndDisabledClientKeepSingleProfile() {
        val data = JsonParser.parseString(response).asJsonObject
        assertNull(MembershipPayload.parse(response, true, "JOKER").pair)
        assertNull(MembershipPayload.parse(response, false, "", pin).pair)
        data.remove("standby")
        val legacy = MembershipPayload.parse(data.toString(), true, "JOKER", pin)
        assertNull(legacy.pair)
        assertEquals("8.8.8.8", legacy.profile?.server)
    }

    @Test fun rejectDuplicateUnpinnedOrUnexpectedBackupFields() {
        for (bad in listOf(response.replace("1.1.1.1", "8.8.8.8"), response.replace("1.1.1.1", "10.0.0.1"),
            response.replace(pin, primary), response.replace(primary, pin), response.replace(pin, "A".repeat(43)),
            response.replace("443", "8443"), response.replace("\"standby\":{", "\"standby\":{\"id\":\"$id\","))) {
            assertThrows(IllegalArgumentException::class.java) { stored(bad) }
        }
    }

    @Test fun staleOrExpiredStandbyCannotBeResolved() {
        fun change(raw: String) = checkNotNull(StandbyPair.read(raw, pin, 1000)).change(SavedRoute.PRIMARY)
        val other = change(stored())
        assertNull(StandbyPair.resolve(other, pin, 999))
        assertNotNull(StandbyPair.resolve(other, pin, 605799))
        assertNull(StandbyPair.resolve(other, pin, 605800))
        assertNull(StandbyPair.resolve(other, "", 1001))
        assertNull(StandbyPair.resolve(other, primary, 1001))
        assertNull(StandbyPair.resolve(other.replace("1.1.1.1", "127.0.0.1"), pin, 1001))
        val short = change(stored(response.replace("865000", "1010").replace("days\":10", "days\":1")))
        assertNull(StandbyPair.resolve(short, pin, 1010))
    }

    @Test fun offlineButtonDoesNotRedeemOrReportFreshEntitlement() {
        val source = object : MembershipSource {
            override val configured = true
            var requests = 0
            var selections = 0
            override suspend fun fetch(key: String?): Membership {
                assertNull(key)
                requests++
                throw MembershipException(MembershipError.NETWORK)
            }
            override suspend fun prepareProfile(name: String): Membership = error("Unexpected profile call")
            override suspend fun savedRoute() = SavedRoute.PRIMARY
            override suspend fun changeSavedRoute(expected: SavedRoute): SavedRoute {
                selections++
                if (expected == SavedRoute.STANDBY) throw MembershipException(MembershipError.STORAGE)
                return SavedRoute.STANDBY
            }
        }
        val scope = CoroutineScope(Job() + Dispatchers.Unconfined)
        try {
            val controller = MembershipController(source, scope)
            assertNull(controller.state.value.savedRoute)
            controller.onAction(MembershipAction.RefreshProfile("JOKER"))
            assertEquals(SavedRoute.PRIMARY, controller.state.value.savedRoute)
            controller.onAction(MembershipAction.ChangeRoute(SavedRoute.PRIMARY))
            controller.onAction(MembershipAction.ChangeRoute(SavedRoute.PRIMARY))
            assertTrue(controller.state.value.offlineChoice)
            assertNull(controller.state.value.membership)
            assertEquals(1, source.selections)
            controller.onAction(MembershipAction.ChangeRoute(SavedRoute.STANDBY))
            assertEquals(MembershipError.STORAGE, controller.state.value.error)
            assertFalse(controller.state.value.offlineChoice)
            assertEquals(1, source.requests)
        } finally { scope.cancel() }
    }
}
