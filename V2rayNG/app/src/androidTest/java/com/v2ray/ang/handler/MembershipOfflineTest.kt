package com.v2ray.ang.handler

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.click
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.v2ray.ang.BuildConfig
import com.v2ray.ang.R
import com.v2ray.ang.ui.membership.MembershipActivity
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

private fun requireLab() {
    assertEquals("com.joker.vpn.shieldtest.emulator",
        InstrumentationRegistry.getInstrumentation().targetContext.packageName)
    assertEquals("https://127.0.0.1:1", BuildConfig.JOKER_ACTIVATION_URL)
    assertEquals("AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA", BuildConfig.JOKER_STANDBY_PUBLIC_KEY)
}

@RunWith(AndroidJUnit4::class)
class MembershipStandbySeedTest {
    @Test fun seed() {
        requireLab()
        assertNull(MmkvManager.decodeServerConfig(MmkvManager.MEMBERSHIP_PROFILE_GUID))
        val now = System.currentTimeMillis() / 1000
        val data = """{"server_time":$now,"expires_at":${now + 86400},"status":"active","remaining_days":1,
            "vpn":{"schema":1,"host":"8.8.8.8","port":443,"id":"38394759-4033-4abc-8fc0-148c67c839a0",
            "public_key":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8","security":"reality",
            "network":"tcp","short_id":"ab","sni":"one.example","flow":""},
            "standby":{"schema":1,"host":"1.1.1.1","port":443,"public_key":"${BuildConfig.JOKER_STANDBY_PUBLIC_KEY}",
            "security":"reality","network":"tcp","short_id":"cd","sni":"two.example","flow":""}}"""
        val parsed = MembershipPayload.parse(data, true, "JOKER", BuildConfig.JOKER_STANDBY_PUBLIC_KEY)
        MmkvManager.saveMembershipProfile(checkNotNull(parsed.profile), checkNotNull(parsed.pair))
        assertEquals(SavedRoute.PRIMARY, MmkvManager.savedRoute())
    }
}

@RunWith(AndroidJUnit4::class)
class MembershipOfflineTest {
    @get:Rule val compose = createAndroidComposeRule<MembershipActivity>()

    @Test fun useSavedRouteWithoutApi() {
        requireLab()
        val first = when (InstrumentationRegistry.getArguments().getString("phase")) {
            "standby" -> true
            "primary" -> false
            else -> error("Missing phase")
        }
        val choose = compose.activity.getString(if (first) R.string.joker_choose_standby else R.string.joker_choose_primary)
        val next = compose.activity.getString(if (first) R.string.joker_saved_standby else R.string.joker_saved_primary)
        fun waitFor(text: String) = compose.waitUntil(30000) {
            compose.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty()
        }
        waitFor(choose)
        compose.onNodeWithText(choose).performScrollTo().assertIsDisplayed().performTouchInput { click() }
        waitFor(next)
        compose.onNodeWithText(next).performScrollTo().assertIsDisplayed()
        val guid = MmkvManager.MEMBERSHIP_PROFILE_GUID
        assertEquals(if (first) "1.1.1.1" else "8.8.8.8", MmkvManager.decodeServerConfig(guid)?.server)
        assertTrue(MmkvManager.getSelectServer().isNullOrBlank())
        assertEquals(1, MmkvManager.decodeServerList("").count { it == guid })
        if (!first) {
            MmkvManager.forgetStandby()
            assertNull(MmkvManager.savedRoute())
            MmkvManager.removeServer(guid)
        }
    }
}
