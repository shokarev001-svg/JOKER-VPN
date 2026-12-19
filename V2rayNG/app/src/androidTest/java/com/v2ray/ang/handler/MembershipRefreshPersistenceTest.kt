package com.v2ray.ang.handler

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.v2ray.ang.ui.membership.MembershipAction
import com.v2ray.ang.ui.membership.MembershipController
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.cancel
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

/** Two separate instrumentation invocations on a clean, offline lab install. */
@RunWith(AndroidJUnit4::class)
class MembershipRefreshPersistenceTest {
    private val guid = MmkvManager.MEMBERSHIP_PROFILE_GUID

    private fun profile(host: String, name: String) = MembershipPayload.parse(
        """{"status":"active","remaining_days":1,"server_time":1000,"expires_at":87400,
        "vpn":{"schema":1,"id":"38394759-4033-4abc-8fc0-148c67c839a0",
        "host":"$host","port":443,"network":"tcp","security":"reality",
        "sni":"vpn.example","public_key":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
        "short_id":"0123456789abcdef","flow":"xtls-rprx-vision"}}""", true, name)

    private fun checkStored(host: String) {
        assertEquals(host, MmkvManager.decodeServerConfig(guid)?.server)
        assertEquals(1, MmkvManager.decodeServerList("").count { it == guid })
        assertTrue(MmkvManager.getSelectServer().isNullOrBlank())
    }

    @Test fun refreshAndReopen() {
        assertEquals("com.joker.vpn.shieldtest.emulator",
            InstrumentationRegistry.getInstrumentation().targetContext.packageName)
        when (InstrumentationRegistry.getArguments().getString("phase")) {
            "refresh" -> {
                assertNull(MmkvManager.decodeServerConfig(guid))
                assertTrue(MmkvManager.getSelectServer().isNullOrBlank())
                MmkvManager.saveMembershipProfile(checkNotNull(profile("192.0.2.1", "Lab").profile))
                checkStored("192.0.2.1")
                val source = object : MembershipSource {
                    override val configured = true
                    override suspend fun fetch(key: String?): Membership {
                        assertNull(key)
                        return Membership("active", 1)
                    }
                    override suspend fun prepareProfile(name: String): Membership {
                        val parsed = profile("198.51.100.2", name)
                        assertEquals(guid, MmkvManager.saveMembershipProfile(checkNotNull(parsed.profile)))
                        return parsed.membership
                    }
                }
                val scope = CoroutineScope(Job() + Dispatchers.Unconfined)
                try {
                    val controller = MembershipController(source, scope)
                    controller.onAction(MembershipAction.RefreshProfile("Lab"))
                    assertEquals(Membership("active", 1), controller.state.value.membership)
                    assertTrue(controller.state.value.profileSaved)
                    checkStored("198.51.100.2")
                } finally { scope.cancel() }
            }
            "reopen" -> {
                checkStored("198.51.100.2")
                MmkvManager.removeServer(guid)
            }
            else -> error("Specify the isolated refresh or reopen phase")
        }
    }
}
