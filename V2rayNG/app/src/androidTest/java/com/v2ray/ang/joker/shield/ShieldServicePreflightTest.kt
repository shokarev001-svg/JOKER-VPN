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
import com.v2ray.ang.handler.MmkvManager
import com.v2ray.ang.service.CoreVpnService
import com.v2ray.ang.ui.main.MainActivity
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

/** Fresh offline CI emulator only. Never run on a subscriber package. */
@RunWith(AndroidJUnit4::class)
class ShieldServicePreflightTest {
    @Suppress("DEPRECATION")
    @Test
    fun emptyProfileStopsAuthorizedServiceStart() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val context = instrumentation.targetContext
        assertEquals("com.joker.vpn.shieldtest.emulator", context.packageName)
        assertTrue("Fresh profile required", MmkvManager.getSelectServer().isNullOrBlank())
        assertNull("CI emulator VPN consent must be provisioned", VpnService.prepare(context))
        val manager = context.getSystemService(Context.ACTIVITY_SERVICE) as ActivityManager
        fun serviceRunning() = manager.getRunningServices(Int.MAX_VALUE).any {
            it.service.packageName == context.packageName &&
                it.service.className == CoreVpnService::class.java.name
        }
        assertFalse("Service must initially be stopped", serviceRunning())
        // Enable lifecycle INFO evidence in this disposable emulator before daemon startup.
        assertTrue(MmkvManager.encodeSettings(AppConfig.PREF_LOGLEVEL, "info"))
        val scenario = ActivityScenario.launch(MainActivity::class.java)
        try {
            scenario.onActivity { activity ->
                val intent = Intent(activity, CoreVpnService::class.java)
                    .setAction(VpnService.SERVICE_INTERFACE)
                assertNotNull(activity.startForegroundService(intent))
            }
            // The workflow clears logcat before this run. Observe the daemon
            // rejecting this start before checking for a subsequent restart.
            val command = "logcat -d -s " + context.packageName + ":V"
            val rejectBy = SystemClock.elapsedRealtime() + 15000
            var rejected = false
            while (!rejected && SystemClock.elapsedRealtime() < rejectBy) {
                val fd = instrumentation.uiAutomation.executeShellCommand(command)
                android.os.ParcelFileDescriptor.AutoCloseInputStream(fd).bufferedReader().useLines { lines ->
                    rejected = lines.any { "StartCore-VPN: Selected profile unavailable" in it }
                }
                if (!rejected) SystemClock.sleep(200)
            }
            assertTrue("Daemon must reject missing profile", rejected)
            val deadline = SystemClock.elapsedRealtime() + 10000
            while (serviceRunning() && SystemClock.elapsedRealtime() < deadline) {
                SystemClock.sleep(200)
            }
            assertFalse("Rejected service must stop", serviceRunning())
            SystemClock.sleep(1000)
            assertFalse("Service must not immediately restart", serviceRunning())
            assertTrue(MmkvManager.getSelectServer().isNullOrBlank())
        } finally {
            scenario.close()
        }
    }
}
