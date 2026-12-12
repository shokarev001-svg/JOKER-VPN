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
class ShieldBoundServiceStopTest {
    @Suppress("DEPRECATION")
    @Test
    fun directStopRetainsBindingThenAppStopAndExplicitRestart() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        assertEquals("com.joker.vpn.shieldtest.emulator", context.packageName)
        assertTrue(MmkvManager.getSelectServer().isNullOrBlank())
        assertTrue(MmkvManager.decodeAllServerList().isEmpty())
        assertNull(VpnService.prepare(context))
        assertTrue(MmkvManager.encodeSettings(AppConfig.PREF_LOGLEVEL, "info"))
        val manager = context.getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager
        fun serviceInfo() = manager.getRunningServices(Int.MAX_VALUE).firstOrNull {
            it.service.packageName == context.packageName &&
                it.service.className == CoreVpnService::class.java.name
        }
        fun running() = serviceInfo() != null
        // Fixed state fields only, never service intents, profile details or destinations.
        fun snapshot(stage: String) {
            val info = serviceInfo()
            android.util.Log.i(context.packageName,
                "SHIELD_DESTROY_LAB stage=$stage present=${info != null} started=${info?.started == true} foreground=${info?.foreground == true} clients=${info?.clientCount ?: 0}")
        }
        fun awaitState(expected: Boolean) {
            val deadline = SystemClock.elapsedRealtime() + 15000
            while (running() != expected && SystemClock.elapsedRealtime() < deadline) {
                SystemClock.sleep(200)
            }
            if (running() != expected) snapshot("AWAIT_TIMEOUT")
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
            method = "none"
            security = "none"
        }
        val guid = MmkvManager.encodeServerConfig("", profile)
        MmkvManager.setSelectServer(guid)
        try {
            val scenario = ActivityScenario.launch(MainActivity::class.java)
            try {
                repeat(2) { cycle ->
                    scenario.onActivity { activity ->
                        assertNotNull(activity.startForegroundService(Intent(activity, CoreVpnService::class.java)))
                    }
                    awaitState(true)
                    SystemClock.sleep(2000)
                    assertTrue("Service must remain running", running())
                    scenario.onActivity { activity ->
                        if (cycle == 0) {
                            // Stop the Android service directly, not via the usual app stop broadcast.
                            snapshot("BEFORE_DIRECT_STOP")
                            assertTrue(activity.stopService(Intent(activity, CoreVpnService::class.java)))
                            snapshot("DIRECT_STOP_RETURNED")
                        } else {
                            LauncherManager.stopService(activity)
                        }
                    }
                    if (cycle == 0) {
                        val deadline = SystemClock.elapsedRealtime() + 5000
                        while (serviceInfo()?.started != false && SystemClock.elapsedRealtime() < deadline) {
                            SystemClock.sleep(100)
                        }
                        val bound = serviceInfo()
                        assertNotNull("Expected OS-bound VPN service after direct stop in this lab", bound)
                        assertFalse("Direct stop must clear started state", bound!!.started)
                        assertTrue("Expected a retained binding", bound.clientCount > 0)
                        snapshot("BOUND_STOP_CONFIRMED")
                        // Normal app stop explicitly releases native resources and the TUN.
                        scenario.onActivity { LauncherManager.stopService(it) }
                    }
                    awaitState(false)
                    SystemClock.sleep(1500)
                    assertFalse("Service must remain stopped", running())
                    assertEquals(guid, MmkvManager.getSelectServer())
                }
            } finally {
                snapshot("BEFORE_FINALLY_STOP")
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
