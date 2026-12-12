package com.v2ray.ang.joker.shield

import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.SystemClock
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.v2ray.ang.AppConfig
import com.v2ray.ang.core.LauncherManager
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.handler.MmkvManager
import com.v2ray.ang.service.CoreVpnService
import com.v2ray.ang.ui.main.MainActivity
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

/** Offline emulator lifecycle lab, not a tunnel or authenticated endpoint test. */
@RunWith(AndroidJUnit4::class)
class ShieldInvalidProfileRecoveryTest {
    @Suppress("DEPRECATION")
    @Test
    fun invalidProfileRejectedThenCorrectedProfileStarts() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        assertEquals("com.joker.vpn.shieldtest.emulator", context.packageName)
        assertTrue(MmkvManager.getSelectServer().isNullOrBlank())
        assertTrue(MmkvManager.decodeAllServerList().isEmpty())
        assertNull(VpnService.prepare(context))
        assertTrue(MmkvManager.encodeSettings(AppConfig.PREF_LOGLEVEL, "info"))
        val manager = context.getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager
        fun running() = manager.getRunningServices(Int.MAX_VALUE).any {
            it.service.packageName == context.packageName &&
                it.service.className == CoreVpnService::class.java.name
        }
        fun awaitState(expected: Boolean) {
            val deadline = SystemClock.elapsedRealtime() + 15000
            while (running() != expected && SystemClock.elapsedRealtime() < deadline) {
                SystemClock.sleep(200)
            }
            assertEquals(expected, running())
        }
        assertFalse(running())
        // Deliberately unreachable loopback endpoint. No external server or credential.
        val profile = ProfileItem.create(EConfigType.VLESS).apply {
            remarks = "Shield synthetic offline lifecycle"
            server = "127.0.0.1"
            serverPort = "1"
            password = "00000000-0000-4000-8000-000000000001"
            network = "tcp"
            // VLESS requires an explicit protocol encryption value, even in this loopback-only fixture.
            method = null
            security = "none"
        }
        val guid = MmkvManager.encodeServerConfig("", profile)
        MmkvManager.setSelectServer(guid)
        try {
            val scenario = ActivityScenario.launch(MainActivity::class.java)
            try {
                scenario.onActivity { activity ->
                    assertNotNull(activity.startForegroundService(Intent(activity, CoreVpnService::class.java)))
                }
                // CI also requires actual startup failure and destruction markers.
                SystemClock.sleep(3000)
                awaitState(false)
                SystemClock.sleep(1000)
                assertFalse("Rejected profile must remain stopped", running())
                assertEquals(guid, MmkvManager.getSelectServer())
                assertNull(MmkvManager.decodeServerConfig(guid)?.method)
                // Explicit correction by the test owner; never silently repair subscriber settings.
                profile.method = "none"
                assertEquals(guid, MmkvManager.encodeServerConfig(guid, profile))
                assertEquals("none", MmkvManager.decodeServerConfig(guid)?.method)
                scenario.onActivity { activity ->
                    assertNotNull(activity.startForegroundService(Intent(activity, CoreVpnService::class.java)))
                }
                awaitState(true)
                SystemClock.sleep(2000)
                assertTrue("Corrected profile must remain running", running())
                scenario.onActivity { LauncherManager.stopService(it) }
                awaitState(false)
                SystemClock.sleep(1500)
                assertFalse("Service must remain stopped", running())
                assertEquals(guid, MmkvManager.getSelectServer())
            } finally {
                scenario.onActivity { LauncherManager.stopService(it) }
                awaitState(false)
                scenario.close()
            }
        } finally {
            MmkvManager.removeServer(guid)
        }
        assertTrue(MmkvManager.getSelectServer().isNullOrBlank())
    }
}
