package com.v2ray.ang.service

import android.annotation.SuppressLint
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Network
import android.net.ProxyInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.StrictMode
import com.v2ray.ang.AppConfig
import com.v2ray.ang.AppConfig.LOOPBACK
import com.v2ray.ang.BuildConfig
import com.v2ray.ang.contracts.ServiceControl
import com.v2ray.ang.contracts.Tun2SocksControl
import com.v2ray.ang.core.CoreServiceManager
import com.v2ray.ang.handler.AppLocaleManager
import com.v2ray.ang.handler.MmkvManager
import com.v2ray.ang.handler.NotificationManager
import com.v2ray.ang.handler.SettingsManager
import com.v2ray.ang.joker.shield.AppRoutingPlan
import com.v2ray.ang.joker.shield.LocalProbeWindow
import com.v2ray.ang.joker.shield.ShieldLifecycleObserver
import com.v2ray.ang.root.RootLanSharing
import com.v2ray.ang.util.LogUtil
import com.v2ray.ang.util.Utils
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull
import java.io.IOException
import java.lang.ref.SoftReference
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlin.coroutines.resume

@SuppressLint("VpnServicePolicy")
class CoreVpnService : VpnService(), ServiceControl {
    private lateinit var mInterface: ParcelFileDescriptor
    private var isRunning = false
    private var tun2SocksService: Tun2SocksControl? = null
    private val isStartingLock = AtomicBoolean(false)

    override fun onCreate() {
        super.onCreate()
        LogUtil.i(AppConfig.TAG, "StartCore-VPN: Service created")
        val policy = StrictMode.ThreadPolicy.Builder().permitAll().build()
        StrictMode.setThreadPolicy(policy)
        CoreServiceManager.serviceControl = SoftReference(this)
    }

    override fun onRevoke() {
        observeShield(ShieldLifecycleObserver.Event.REVOKED)
        LogUtil.w(AppConfig.TAG, "StartCore-VPN: Permission revoked")
        stopAllService()
    }

//    override fun onLowMemory() {
//        stopV2Ray()
//        super.onLowMemory()
//    }

    override fun onDestroy() {
        super.onDestroy()
        observeShield(ShieldLifecycleObserver.Event.DESTROYED)
        LogUtil.i(AppConfig.TAG, "StartCore-VPN: Service destroyed")

        // A service destruction without a preceding stop must also release
        // native resources and invalidate pending recovery work. Normal stop
        // already sets isRunning to false and owns interface cleanup.
        if (isRunning) {
            try {
                stopAllService(isForced = false)
            } catch (_: Exception) {
                LogUtil.e(AppConfig.TAG, "StartCore-VPN: Destroy cleanup failed")
            } finally {
                try {
                    if (::mInterface.isInitialized) {
                        mInterface.close()
                        LogUtil.i(AppConfig.TAG, "StartCore-VPN: VPN interface closed in onDestroy")
                    }
                } catch (_: Exception) {
                    LogUtil.e(AppConfig.TAG, "StartCore-VPN: Failed to close interface in onDestroy")
                }
            }
        }

        unlockStart()
        NotificationManager.cancelNotification()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        NotificationManager.ensureForeground()
        // An already established interface with a running core must not be
        // replaced by a duplicate start (including an Always-on system start).
        // This is a local lifecycle check, not tunnel verification.
        if (isRunning && ::mInterface.isInitialized && CoreServiceManager.isRunning()) {
            LogUtil.i(AppConfig.TAG, "StartCore-VPN: Active core start retained")
            return START_STICKY
        }
        // Always-on VPN restarts from OS deliver intent.action == SERVICE_INTERFACE or null intent.
        // Reset the start lock only after ruling out an already active core.
        val isSystemVpnStart = intent == null || intent.action == SERVICE_INTERFACE
        if (isSystemVpnStart) {
            unlockStart()
        }
        if (!tryLockStart()) {
            LogUtil.w(AppConfig.TAG, "StartCore-VPN: Start already in progress")
            return START_NOT_STICKY
        }
        LogUtil.i(AppConfig.TAG, "StartCore-VPN: Service command received, systemVpnStart=$isSystemVpnStart")
        if (!setupVpnService()) {
            observeShield(ShieldLifecycleObserver.Event.START_FAILED)
            unlockStart()
            // Stop service if setup fails to avoid infinite restart loops (START_STICKY)
            stopSelf()
            return START_NOT_STICKY
        }
        return if (startVpnCore()) START_STICKY else START_NOT_STICKY
    }

    override fun getService(): Service {
        return this
    }

    override fun startService() {
        startVpnCore()
    }

    private fun startVpnCore(): Boolean {
        if (!::mInterface.isInitialized) {
            observeShield(ShieldLifecycleObserver.Event.START_FAILED)
            LogUtil.e(AppConfig.TAG, "StartCore-VPN: Interface not initialized")
            stopAllService()
            return false
        }
        if (!CoreServiceManager.startCoreLoop(mInterface)) {
            observeShield(ShieldLifecycleObserver.Event.START_FAILED)
            LogUtil.e(AppConfig.TAG, "StartCore-VPN: Failed to start core loop")
            stopAllService()
            return false
        }

        observeShield(ShieldLifecycleObserver.Event.CORE_STARTED)

        // Start LAN sharing if enabled in settings
        RootLanSharing.startClientSharing(this)
        return true
    }

    override fun stopService() {
        observeShield(ShieldLifecycleObserver.Event.STOPPED)
        stopAllService(true)
    }

    /** Called on the daemon's IO dispatcher, only after an unsuccessful delay test. */
    internal suspend fun observeSubscriberPath(
        network: Network, host: String, current: () -> Boolean
    ): LocalProbeWindow.Observation {
        val primary = LocalProbeWindow.address(host) ?: return LocalProbeWindow.Observation.INDETERMINATE
        val origin = LocalProbeWindow.controlOrigin(BuildConfig.JOKER_ACTIVATION_URL, host)
        return LocalProbeWindow.observe(
            current, android.os.SystemClock::elapsedRealtime,
            connect = {
                probeSocket(network, current) { socket ->
                    val target = InetSocketAddress(InetAddress.getByAddress(primary), 443)
                    try {
                        socket.connect(target, 3000)
                        LocalProbeWindow.Connection.OPEN
                    } catch (_: SocketTimeoutException) {
                        LocalProbeWindow.Connection.TIMEOUT
                    }
                }
            },
            control = control@{
                val (name, port) = origin ?: return@control false
                val bytes = LocalProbeWindow.address(name) ?: return@control false
                probeSocket(network, current) { socket ->
                    socket.connect(InetSocketAddress(InetAddress.getByAddress(bytes), port), 1800)
                    if (!current()) return@probeSocket LocalProbeWindow.Connection.ERROR
                    val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
                    (factory.createSocket(socket, name, port, true) as SSLSocket).use { tls ->
                        tls.soTimeout = 2000
                        tls.sslParameters = tls.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
                        tls.startHandshake()
                        LocalProbeWindow.Connection.OPEN
                    }
                } == LocalProbeWindow.Connection.OPEN
            },
            pause = { delay(1000L) }
        )
    }

    // Cancellation closes a blocking connect/handshake. A bind error or outer
    // deadline never counts as a TCP timeout. No traffic goes via the default route.
    private suspend fun probeSocket(
        network: Network, current: () -> Boolean, attempt: (Socket) -> LocalProbeWindow.Connection
    ): LocalProbeWindow.Connection = withTimeoutOrNull(4500L) {
        suspendCancellableCoroutine<LocalProbeWindow.Connection> { continuation ->
            val outcome = try {
                Socket(java.net.Proxy.NO_PROXY).use { socket ->
                    continuation.invokeOnCancellation { runCatching { socket.close() } }
                    if (!continuation.isActive || !current() || !protect(socket)) {
                        LocalProbeWindow.Connection.ERROR
                    } else {
                        network.bindSocket(socket)
                        if (continuation.isActive && current()) attempt(socket)
                        else LocalProbeWindow.Connection.ERROR
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (continuation.isActive && current()) {
                    LogUtil.w(AppConfig.TAG, "GLOBAL_SHIELD VPN subscriber path probe failed",
                        IOException(e.javaClass.simpleName))
                }
                LocalProbeWindow.Connection.ERROR
            }
            continuation.resume(outcome)
        }
    } ?: LocalProbeWindow.Connection.ERROR

    override fun vpnProtect(socket: Int): Boolean {
        return protect(socket)
    }

    override fun setUnderlyingNetworks(networks: Array<Network>?): Boolean {
        return super<VpnService>.setUnderlyingNetworks(networks)
    }

    override fun attachBaseContext(newBase: Context?) {
        val context = newBase?.let(AppLocaleManager::localizedContext)
        super.attachBaseContext(context)
    }

    /**
     * Sets up the VPN service.
     * Prepares the VPN and configures it if preparation is successful.
     */
    private fun setupVpnService(): Boolean {
        val prepare = prepare(this)
        if (prepare != null) {
            LogUtil.e(AppConfig.TAG, "StartCore-VPN: Permission not granted")
            return false
        }

        // System starts (including always-on) must not establish a fresh TUN
        // before a selected profile can even be decoded. Native validation
        // still occurs later; this preflight is not a tunnel verification.
        val selected = MmkvManager.getSelectServer()
        if (selected.isNullOrBlank() || MmkvManager.decodeServerConfig(selected) == null) {
            LogUtil.w(AppConfig.TAG, "StartCore-VPN: Selected profile unavailable")
            return false
        }

        if (configureVpnService() != true) {
            LogUtil.e(AppConfig.TAG, "StartCore-VPN: Configuration failed")
            return false
        }

        runTun2socks()
        return true
    }

    /**
     * Configures the VPN service.
     * @return True if the VPN service was configured successfully, false otherwise.
     */
    private fun configureVpnService(): Boolean {
        val builder = Builder()

        // Configure network settings (addresses, routing and DNS)
        configureNetworkSettings(builder)

        // Configure app-specific settings (session name and per-app proxy)
        configurePerAppProxy(builder)

        // Close the old interface since the parameters have been changed
        try {
            if (::mInterface.isInitialized) {
                mInterface.close()
            }
        } catch (e: Exception) {
            LogUtil.w(AppConfig.TAG, "Failed to close old interface", e)
        }

        // Configure platform-specific features
        configurePlatformFeatures(builder)

        // Create a new interface using the builder and save the parameters
        try {
            mInterface = builder.establish()!!
            isRunning = true
            return true
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "Failed to establish VPN interface", e)
            stopAllService()
        }
        return false
    }

    /**
     * Configures the basic network settings for the VPN.
     * This includes IP addresses, routing rules, and DNS servers.
     *
     * @param builder The VPN Builder to configure
     */
    private fun configureNetworkSettings(builder: Builder) {
        val vpnConfig = SettingsManager.getCurrentVpnInterfaceAddressConfig()
        val bypassLan = SettingsManager.routingRulesetsBypassLan()

        // Configure IPv4 settings
        builder.setMtu(SettingsManager.getVpnMtu())
        builder.addAddress(vpnConfig.ipv4Client, 30)

        // Configure routing rules
        if (bypassLan) {
            AppConfig.ROUTED_IP_LIST.forEach {
                val addr = it.split('/')
                builder.addRoute(addr[0], addr[1].toInt())
            }
        } else {
            builder.addRoute("0.0.0.0", 0)
        }

        // Configure IPv6 if enabled
        if (MmkvManager.decodeSettingsBool(AppConfig.PREF_IPV6_ENABLED) == true) {
            builder.addAddress(vpnConfig.ipv6Client, 126)
            if (bypassLan) {
                builder.addRoute("2000::", 3) // Currently only 1/8 of total IPv6 is in use
                builder.addRoute("fc00::", 18) // Xray-core default FakeIPv6 Pool
            } else {
                builder.addRoute("::", 0)
            }
        }

        // Configure DNS servers
        //if (MmkvManager.decodeSettingsBool(AppConfig.PREF_LOCAL_DNS_ENABLED) == true) {
        //  builder.addDnsServer(PRIVATE_VLAN4_ROUTER)
        //} else {
        SettingsManager.getVpnDnsServers().forEach {
            if (Utils.isPureIpAddress(it)) {
                builder.addDnsServer(it)
            }
        }

        //builder.setSession(V2RayServiceManager.getRunningServerName())
    }

    /**
     * Configures platform-specific VPN features for different Android versions.
     *
     * @param builder The VPN Builder to configure
     */
    private fun configurePlatformFeatures(builder: Builder) {
        // Android Q (API 29) and above: Configure metering and HTTP proxy
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
            if (MmkvManager.decodeSettingsBool(AppConfig.PREF_APPEND_HTTP_PROXY)) {
                builder.setHttpProxy(ProxyInfo.buildDirectProxy(LOOPBACK, SettingsManager.getHttpPort()))
            }
        }
    }

    /**
     * Configures per-app proxy rules for the VPN builder.
     *
     * - If per-app proxy is not enabled, disallow the VPN service's own package.
     * - If no apps are selected, disallow the VPN service's own package.
     * - If bypass mode is enabled, disallow all selected apps (including self).
     * - If proxy mode is enabled, only allow the selected apps (excluding self).
     *
     * @param builder The VPN Builder to configure.
     */
    private fun configurePerAppProxy(builder: Builder) {
        if (BuildConfig.JOKER_FIVE_USER_ROUTING) {
            MmkvManager.applyBetaRoutingBeforeTunnel(shieldLockdownState() == ShieldLifecycleObserver.Lockdown.DISABLED)
        }
        val plan = AppRoutingPlan.create(
            enabled = MmkvManager.decodeSettingsBool(AppConfig.PREF_PER_APP_PROXY),
            bypass = MmkvManager.decodeSettingsBool(AppConfig.PREF_BYPASS_APPS),
            selected = MmkvManager.decodeSettingsStringSet(AppConfig.PREF_PER_APP_PROXY_SET),
            self = BuildConfig.APPLICATION_ID
        )
        var applied = 0
        plan.packages.forEach { packageName ->
            try {
                when (plan.mode) {
                    AppRoutingPlan.Mode.EXCLUDE -> builder.addDisallowedApplication(packageName)
                    AppRoutingPlan.Mode.INCLUDE -> builder.addAllowedApplication(packageName)
                }
                applied++
            } catch (_: PackageManager.NameNotFoundException) {
                LogUtil.w(AppConfig.TAG, "StartCore-VPN: Selected application unavailable")
            }
        }
        // An include list with no installed matches must not silently become
        // unrestricted routing. No allow rule was installed in this case.
        if (plan.mode == AppRoutingPlan.Mode.INCLUDE && applied == 0) {
            builder.addDisallowedApplication(BuildConfig.APPLICATION_ID)
        }
    }

    /**
     * Runs the tun2socks process.
     * Starts the tun2socks process with the appropriate parameters.
     */
    private fun runTun2socks() {
        if (SettingsManager.isUsingHevTun()) {
            tun2SocksService = TProxyService(
                context = applicationContext,
                vpnInterface = mInterface,
                isRunningProvider = { isRunning },
                restartCallback = { runTun2socks() }
            )
        } else {
            tun2SocksService = null
        }

        tun2SocksService?.startTun2Socks()
    }

    private fun stopAllService(isForced: Boolean = true) {
//        val configName = defaultDPreference.getPrefString(PREF_CURR_CONFIG_GUID, "")
//        val emptyInfo = VpnNetworkInfo()
//        val info = loadVpnNetworkInfo(configName, emptyInfo)!! + (lastNetworkInfo ?: emptyInfo)
//        saveVpnNetworkInfo(configName, info)
        unlockStart()
        isRunning = false

        tun2SocksService?.stopTun2Socks()
        tun2SocksService = null

        RootLanSharing.stopClientSharing(this)

        CoreServiceManager.stopCoreLoop()

        if (isForced) {
            //stopSelf has to be called ahead of mInterface.close(). otherwise v2ray core cannot be stooped
            //It's strage but true.
            //This can be verified by putting stopself() behind and call stopLoop and startLoop
            //in a row for several times. You will find that later created v2ray core report port in use
            //which means the first v2ray core somehow failed to stop and release the port.
            stopSelf()

            // Add a small delay to allow the async core stop operation to complete
            // before closing the VPN interface, preventing a race condition that can
            // leave the VPN icon in the status bar after stopping the service.
            try {
                Thread.sleep(100)
            } catch (e: InterruptedException) {
                LogUtil.w(AppConfig.TAG, "StartCore-VPN: Sleep interrupted", e)
            }

            try {
                if (::mInterface.isInitialized) {
                    mInterface.close()
                    LogUtil.i(AppConfig.TAG, "StartCore-VPN: VPN interface closed")
                }
            } catch (e: Exception) {
                LogUtil.e(AppConfig.TAG, "StartCore-VPN: Failed to close interface", e)
            }
        }
    }

    // Read-only observation of OS flags; never enables lockdown or verifies routing.
    internal fun shieldLockdownState(): ShieldLifecycleObserver.Lockdown =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            ShieldLifecycleObserver.classifyLockdown(
                runCatching { isAlwaysOn }.getOrNull(),
                runCatching { isLockdownEnabled }.getOrNull()
            )
        } else ShieldLifecycleObserver.Lockdown.UNKNOWN

    private fun observeShield(event: ShieldLifecycleObserver.Event) {
        // This diagnostic is not tunnel verification and must not affect startup.
        LogUtil.i(AppConfig.TAG, ShieldLifecycleObserver.recordDiagnostic(event, shieldLockdownState(), android.os.SystemClock.elapsedRealtime()))
    }

    fun tryLockStart(): Boolean {
        LogUtil.w(AppConfig.TAG, "StartCore-VPN: tryLockStart: ${isStartingLock.get()}")
        return isStartingLock.compareAndSet(false, true)
    }

    fun unlockStart() {
        isStartingLock.set(false)
        LogUtil.w(AppConfig.TAG, "StartCore-VPN: unlockStart")
    }
}
