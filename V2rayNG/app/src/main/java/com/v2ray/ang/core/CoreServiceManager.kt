package com.v2ray.ang.core

import android.app.Activity
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import androidx.core.content.ContextCompat
import com.v2ray.ang.AppConfig
import com.v2ray.ang.contracts.IDialerService
import com.v2ray.ang.contracts.ServiceControl
import com.v2ray.ang.dto.ConnectionTestResult
import com.v2ray.ang.dto.OutboundTrafficStat
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.BrowserDialerMode
import com.v2ray.ang.extension.delay
import com.v2ray.ang.extension.isNotNullEmpty
import com.v2ray.ang.handler.MmkvManager
import com.v2ray.ang.handler.NotificationManager
import com.v2ray.ang.handler.SettingsManager
import com.v2ray.ang.handler.SpeedtestManager
import com.v2ray.ang.helper.MessageHelper
import com.v2ray.ang.joker.shield.NativeOperationGate
import com.v2ray.ang.joker.shield.LocalCoreObservation
import com.v2ray.ang.joker.shield.LocalProbeWindow
import com.v2ray.ang.joker.shield.ProbeEpoch
import com.v2ray.ang.joker.shield.ReloadGate
import com.v2ray.ang.joker.shield.ShieldLifecycleObserver
import com.v2ray.ang.joker.shield.RecoveryDecisionBridge
import com.v2ray.ang.joker.shield.TransportReadiness
import com.v2ray.ang.service.CoreVpnService
import com.v2ray.ang.service.DialerNativeService
import com.v2ray.ang.service.DialerWebviewService
import com.v2ray.ang.service.NetworkMonitor
import com.v2ray.ang.util.LogUtil
import com.v2ray.ang.util.Utils
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import libv2ray.CoreCallbackHandler
import libv2ray.CoreController
import libv2ray.ProcessFinder
import java.lang.ref.SoftReference
import java.net.InetSocketAddress

object CoreServiceManager {

    private val coreController: CoreController = CoreNativeManager.newCoreController(CoreCallback())
    private val mMsgReceive = ReceiveMessageHandler()
    @Volatile private var currentConfig: ProfileItem? = null
    // Bind automatic handover to the explicitly started profile, not the UI selection.
    @Volatile private var runningProfileGuid: String? = null
    private var processFinder: XrayProcessFinder? = null
    private var browserDialer: IDialerService? = null
    @Volatile private var networkMonitor: NetworkMonitor? = null
    private val probeEpoch = ProbeEpoch()
    private val localCoreObservation = LocalCoreObservation()
    private val connectionTestScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private val lifecycleEpoch = ProbeEpoch()
    // Cancellation wiring only. No issuance or native failover is enabled.
    private val shieldRecoveryAdmission = RecoveryDecisionBridge()
    private val nativeOperations = NativeOperationGate()
    private val reloadGate = ReloadGate()
    private val isReloading: Boolean get() = reloadGate.isActive()

    /** Tun descriptor the core was started with, null in the proxy only and root run modes. */
    private var currentVpnInterface: ParcelFileDescriptor? = null

    var serviceControl: SoftReference<ServiceControl>? = null
        set(value) {
            if (field?.get() !== value?.get()) shieldRecoveryAdmission.cancel()
            if (field?.get() !== value?.get()) {
                if (field?.get() is CoreVpnService) {
                    probeEpoch.invalidate()
                    connectionTestScope.coroutineContext.cancelChildren()
                }
                localCoreObservation.invalidate()
            }
            field = value
            val service = value?.get()?.getService()
            CoreNativeManager.initCoreEnv(service)
            if (service != null && processFinder == null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                processFinder = XrayProcessFinder(service)
                coreController.registerProcessFinder(processFinder)
            }
        }

    /**
     * Checks if the V2Ray service is running.
     * @return True if the service is running, false otherwise.
     */
    fun isRunning() = coreController.isRunning

    /**
     * Gets the name of the currently running server.
     * @return The name of the running server.
     */
    fun getRunningServerName() = currentConfig?.remarks.orEmpty()

    /**
     * Refer to the official documentation for [registerReceiver](https://developer.android.com/reference/androidx/core/content/ContextCompat#registerReceiver(android.content.Context,android.content.BroadcastReceiver,android.content.IntentFilter,int):
     * `registerReceiver(Context, BroadcastReceiver, IntentFilter, int)`.
     * Starts the V2Ray core service.
     */
    fun startCoreLoop(vpnInterface: ParcelFileDescriptor?): Boolean {
        val operation = nativeOperations.tryBegin(NativeOperationGate.Kind.START) ?: return false
        return try {
            startCoreLoopAdmitted(vpnInterface)
        } finally {
            nativeOperations.finish(operation)
        }
    }

    private fun startCoreLoopAdmitted(vpnInterface: ParcelFileDescriptor?): Boolean {
        if (isRunning()) {
            LogUtil.w(AppConfig.TAG, "StartCore-Manager: Core already running")
            return false
        }

        val service = getService()
        if (service == null) {
            LogUtil.e(AppConfig.TAG, "StartCore-Manager: Service is null")
            return false
        }

        lifecycleEpoch.invalidate()
        shieldRecoveryAdmission.cancel()
        localCoreObservation.invalidate()
        try {
            doStartCoreLoop(service, vpnInterface)
            return true
        } catch (e: Exception) {
            val message = "Failed to start VPN core"
            LogUtil.e(AppConfig.TAG, "StartCore-Manager: $message")
            MessageHelper.sendMsg2UI(service, AppConfig.MSG_STATE_START_FAILURE, message)
            NotificationManager.cancelNotification()
            return false
        }
    }

    @Throws(Exception::class)
    private fun doStartCoreLoop(service: Service, vpnInterface: ParcelFileDescriptor?) {
        val mFilter = IntentFilter(AppConfig.BROADCAST_ACTION_SERVICE)
        mFilter.addAction(Intent.ACTION_SCREEN_ON)
        mFilter.addAction(Intent.ACTION_SCREEN_OFF)
        mFilter.addAction(Intent.ACTION_USER_PRESENT)
        ContextCompat.registerReceiver(service, mMsgReceive, mFilter, Utils.receiverFlags())

        currentVpnInterface = vpnInterface
        val guid = MmkvManager.getSelectServer() ?: error("No server selected")
        runningProfileGuid = null
        launchCore(service, vpnInterface, guid)
        runningProfileGuid = guid
        startNetworkMonitor(service)
    }

    @Throws(Exception::class)
    private fun launchCore(service: Service, vpnInterface: ParcelFileDescriptor?, guid: String, isReload: Boolean = false) {
        val config = MmkvManager.decodeServerConfig(guid) ?: error("Failed to decode server config")

        LogUtil.i(AppConfig.TAG, "StartCore-Manager: Starting core loop")
        if (service is CoreVpnService) {
            val isWireguard = config.configType.name == "WIREGUARD"
            val readiness = TransportReadiness.assess(
                config.configType.name, config.security, config.insecure,
                !config.server.isNullOrBlank() && (config.serverPort?.toIntOrNull() ?: 0) in 1..65535,
                if (isWireguard) !config.secretKey.isNullOrBlank() else !config.password.isNullOrBlank(),
                !config.publicKey.isNullOrBlank()
            )
            LogUtil.i(AppConfig.TAG, "GLOBAL_SHIELD transport=${readiness.family.name} security=${readiness.security.name} readiness=${readiness.state.name}")
        }
        val result = CoreConfigManager.getV2rayConfig(service, guid)
        // Never log raw core configuration: it contains VPN credentials and routing details.
        if (!result.status) {
            error(result.errorMessage.ifBlank { "Failed to get V2Ray config" })
        }

        currentConfig = config
        var tunFd = vpnInterface?.fd ?: 0
        val dialerMode = BrowserDialerMode.from(config.browserDialerMode)
        val dialerAddr = if (dialerMode != null) {
            "127.0.0.1:${Utils.findRandomFreePort()}"
        } else {
            ""
        }
        if (SettingsManager.isUsingHevTun()) {
            tunFd = 0
        }

        NotificationManager.showNotification(currentConfig)
        if (dialerAddr.isNotNullEmpty()) {
            CoreNativeManager.reconcileBrowserDialer(dialerAddr)
        }
        coreController.startLoop(result.content, tunFd)

        if (!isRunning()) {
            error("Core failed to start")
        }

        if (browserDialer != null) {
            browserDialer!!.stop()
            browserDialer = null
        }
        when (dialerMode) {
            BrowserDialerMode.OKHTTP -> {
                browserDialer = DialerNativeService()
                browserDialer!!.start(service, dialerAddr)
            }

            BrowserDialerMode.WEBVIEW -> {
                browserDialer = DialerWebviewService()
                browserDialer!!.start(service, dialerAddr)
            }

            else -> {}
        }

        if (!isReload) {
            MessageHelper.sendMsg2UI(service, AppConfig.MSG_STATE_START_SUCCESS, "")
        }
        NotificationManager.startSpeedNotification()
        LogUtil.i(AppConfig.TAG, "StartCore-Manager: Core started successfully")
    }

    /**
     * Stops the V2Ray core service.
     * Unregisters broadcast receivers, stops notifications, and shuts down plugins.
     * @return True if the core was stopped successfully, false otherwise.
     */
    fun stopCoreLoop(): Boolean {
        // Reserve before cleanup; no new native mutation can overtake this stop.
        val operation = nativeOperations.requestStop() ?: return false
        return try {
            stopCoreLoopAdmitted()
        } finally {
            CoroutineScope(Dispatchers.IO).launch {
                // A reload may have temporarily stopped the core. Wait for its
                // exact mutation to finish before checking native running state.
                val started = android.os.SystemClock.elapsedRealtime()
                var slowReported = false
                while (!nativeOperations.tryBeginStop(operation)) {
                    if (!slowReported && android.os.SystemClock.elapsedRealtime() - started >= 10000L) {
                        slowReported = true
                        LogUtil.w(AppConfig.TAG, "StartCore-Manager: Native stop admission delayed")
                    }
                    // Do not discard a requested stop while an older mutation
                    // is still in flight. New mutations remain blocked.
                    kotlinx.coroutines.delay(if (slowReported) 250L else 20L)
                }
                try {
                    if (isRunning()) coreController.stopLoop()
                    if (isRunning()) {
                        LogUtil.e(AppConfig.TAG, "StartCore-Manager: Native stop not confirmed")
                        return@launch
                    }
                    LogUtil.i(AppConfig.TAG, "StartCore-Manager: Native stop confirmed")
                    nativeOperations.finish(operation)
                } catch (_: Exception) {
                    // Keep the reservation active on uncertain native shutdown.
                    LogUtil.e(AppConfig.TAG, "StartCore-Manager: Failed to stop V2Ray loop")
                }
            }
        }
    }

    private fun stopCoreLoopAdmitted(): Boolean {
        lifecycleEpoch.invalidate()
        shieldRecoveryAdmission.cancel()
        localCoreObservation.invalidate()
        probeEpoch.invalidate()
        runningProfileGuid = null
        connectionTestScope.coroutineContext.cancelChildren()
        val service = getService() ?: return false

        networkMonitor?.unregister()
        networkMonitor = null
        currentVpnInterface = null

        // Close existing browser dialer
        CoreNativeManager.reconcileBrowserDialer("")
        if (browserDialer != null) {
            browserDialer!!.stop()
            browserDialer = null
        }

        MessageHelper.sendMsg2UI(service, AppConfig.MSG_STATE_STOP_SUCCESS, "")
        NotificationManager.cancelNotification()

        try {
            service.unregisterReceiver(mMsgReceive)
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "StartCore-Manager: Failed to unregister receiver")
        }

        return true
    }

    /**
     * Subscribes to upstream network changes for whichever run mode is active.
     * All three services share this manager, so the tunnel recovers from a handover in proxy only
     * and root mode as well, not just behind the VPN interface.
     */
    private fun startNetworkMonitor(service: Service) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return
        if (networkMonitor != null) return

        val connectivity = service.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        val control = serviceControl?.get() ?: return
        if (control.getService() !== service) return
        val epoch = lifecycleEpoch.capture()
        fun monitorIsCurrent() = lifecycleEpoch.isCurrent(epoch) &&
            serviceControl?.get() === control && getService() === service
        networkMonitor = NetworkMonitor(
            connectivity = connectivity,
            onUnderlyingNetworksChanged = { networks ->
                if (monitorIsCurrent()) control.setUnderlyingNetworks(networks)
            },
            onHandover = { if (monitorIsCurrent()) reloadCore() },
            shouldRetryHandover = {
                monitorIsCurrent() && service is CoreVpnService && !isRunning() &&
                    currentVpnInterface?.let { descriptor ->
                        runCatching { descriptor.fileDescriptor.valid() }.getOrDefault(false)
                    } == true && runningProfileGuid != null
            },
            onTopologyChanged = { available ->
                if (monitorIsCurrent()) {
                    probeEpoch.invalidate()
                    shieldRecoveryAdmission.cancel()
                    if (service is CoreVpnService) connectionTestScope.coroutineContext.cancelChildren()
                    localCoreObservation.invalidate()
                    observeShield(service, if (available) ShieldLifecycleObserver.Event.NETWORK_CHANGED else ShieldLifecycleObserver.Event.NETWORK_LOST)
                }
            },
        ).also { it.register() }
    }

    /**
     * Restarts the core in place after the upstream network changed: the service, the notification
     * and the VPN interface all stay up, so nothing of this is visible.
     *
     * The config is rebuilt on purpose, outbound server domains are resolved while building it and
     * an address resolved on a network that is gone can be unusable on the new one.
     *
     * @return True if the core is running again.
     */
    private fun reloadCore(): Boolean {
        val epoch = lifecycleEpoch.capture()
        val service = getService() ?: return false
        // A failed previous reload can leave a live VPN interface with a stopped core.
        // Retry only within that existing VPN session; never recreate a closed TUN here.
        val retainedInterface = currentVpnInterface
        fun retainedVpnAvailable() = service is CoreVpnService &&
            retainedInterface != null && currentVpnInterface === retainedInterface &&
            runCatching { retainedInterface.fileDescriptor.valid() }.getOrDefault(false)
        if (!isRunning() && !retainedVpnAvailable()) return false
        val guid = runningProfileGuid ?: return false
        val operation = nativeOperations.tryBegin(NativeOperationGate.Kind.RELOAD) ?: return false
        if (!reloadGate.tryAcquire()) {
            nativeOperations.finish(operation)
            return false
        }
        fun stillCurrent() = nativeOperations.mayContinue(operation) &&
            lifecycleEpoch.isCurrent(epoch) && getService() === service && runningProfileGuid == guid

        return try {
            if (!stillCurrent() || (!isRunning() && !retainedVpnAvailable())) return false
            val tunFd = currentVpnInterface
            val recoveringStoppedCore = !isRunning()

            shieldRecoveryAdmission.cancel()
            probeEpoch.invalidate()
            localCoreObservation.invalidate()
            connectionTestScope.coroutineContext.cancelChildren()
            observeShield(service, ShieldLifecycleObserver.Event.RELOAD_STARTED)
            LogUtil.i(AppConfig.TAG, "StartCore-Manager: Core reload start...")

            // A stop reservation can precede lifecycle invalidation. Recheck
            // both before stopping the core and before relaunching it. An
            // already executing native call remains non-interruptible.
            if (!stillCurrent()) return false
            if (isRunning()) coreController.stopLoop()
            if (!stillCurrent()) return false
            if (service is CoreVpnService && !retainedVpnAvailable()) return false
            launchCore(service, tunFd, guid, isReload = true)
            // Never report a completed reload for a revoked or superseded session.
            if (!stillCurrent() || !isRunning()) return false

            if (recoveringStoppedCore) {
                MessageHelper.sendMsg2UI(service, AppConfig.MSG_STATE_START_SUCCESS, "")
            }
            observeShield(service, ShieldLifecycleObserver.Event.RELOAD_SUCCEEDED)
            LogUtil.i(AppConfig.TAG, "StartCore-Manager: Core reload finished")
            true
        } catch (e: Exception) {
            if (!stillCurrent()) return false
            val message = "Failed to reload VPN core"
            observeShield(service, ShieldLifecycleObserver.Event.RELOAD_FAILED)
            LogUtil.e(AppConfig.TAG, "StartCore-Manager: $message")
            MessageHelper.sendMsg2UI(service, AppConfig.MSG_STATE_START_FAILURE, message)
            false
        } finally {
            nativeOperations.finish(operation)
            reloadGate.release()
        }
    }

    /**
     * Queries and resets all outbound traffic counters in one core call.
     * Go side format: tag,direction,value;tag,direction,value;
     */
    fun queryAllOutboundTrafficStats(): List<OutboundTrafficStat> {
        // The stats manager is gone once the core stops, querying it then reaches into freed state.
        if (!isRunning()) return emptyList()

        val payload = coreController.queryAllOutboundTrafficStats()

        val result = ArrayList<OutboundTrafficStat>()

        payload.split(';').forEach { entry ->
            if (entry.isBlank()) return@forEach

            val parts = entry.split(',', limit = 3)
            if (parts.size != 3) return@forEach

            val value = parts[2].toLongOrNull() ?: return@forEach

            result.add(
                OutboundTrafficStat(
                    tag = parts[0],
                    direction = parts[1],
                    value = value,
                )
            )
        }
//        LogUtil.d(AppConfig.TAG, "Queried outbound traffic stats: $result")
        return result
    }

    /**
     * Measures the connection delay for the current V2Ray configuration.
     * Tests with primary URL first, then falls back to alternative URL if needed.
     * Also fetches remote IP information if the delay test was successful.
     */
    private fun measureV2rayDelay(requestId: String) {
        val service = getService() ?: return
        if (!isRunning() || isReloading) {
            MessageHelper.sendMsg2UI(service, AppConfig.MSG_MEASURE_DELAY_CANCEL, "", requestId)
            return
        }

        // A newer manual request supersedes earlier measurements even in the same session.
        probeEpoch.invalidate()
        localCoreObservation.invalidate()
        connectionTestScope.coroutineContext.cancelChildren()
        val epoch = probeEpoch.capture()
        val observationToken = localCoreObservation.capture()
        val monitor = networkMonitor
        val network = monitor?.probeSnapshot()
        val profile = currentConfig
        val session = lifecycleEpoch.capture()
        connectionTestScope.launch {
            var time = -1L
            var errorStr = ""

            try {
                time = coreController.measureDelay(SettingsManager.getDelayTestUrl())
            } catch (e: Exception) {
                LogUtil.e(AppConfig.TAG, "StartCore-Manager: Failed to measure delay")
                errorStr = "Connection check failed"
            }
            if (time == -1L) {
                ensureActive()
                try {
                    time = coreController.measureDelay(SettingsManager.getDelayTestUrl(true))
                } catch (e: Exception) {
                    LogUtil.e(AppConfig.TAG, "StartCore-Manager: Failed to measure delay")
                    errorStr = "Connection check failed"
                }
            }

            ensureActive()
            val measuredAt = android.os.SystemClock.elapsedRealtime()
            val endpoint = if (time >= 0) SpeedtestManager.getRemoteIPInfo() else null
            val result = ConnectionTestResult(
                delayMillis = time,
                errorMessage = errorStr,
                country = endpoint?.country,
                ipAddress = endpoint?.ipAddress,
            )
            withContext(Dispatchers.Main.immediate) {
                if (isRunning() && !isReloading && probeEpoch.isCurrent(epoch) && getService() === service) {
                    if (service is CoreVpnService) {
                        val now = android.os.SystemClock.elapsedRealtime()
                        if (localCoreObservation.recordFresh(observationToken, time >= 0, measuredAt, now)) {
                            val observation = localCoreObservation.snapshot(observationToken, now)
                            LogUtil.i(AppConfig.TAG, "GLOBAL_SHIELD local_core=${observation.state.name} tunnel=UNVERIFIED")
                        }
                    }
                    observeShield(service, if (time >= 0) ShieldLifecycleObserver.Event.CORE_PROBE_OK else ShieldLifecycleObserver.Event.CORE_PROBE_FAILED)
                    MessageHelper.sendMsg2UI(service, AppConfig.MSG_MEASURE_DELAY_RESULT, result, requestId)
                    if (service is CoreVpnService && time < 0 && profile != null &&
                        monitor != null && network != null &&
                        runningProfileGuid == MmkvManager.MEMBERSHIP_PROFILE_GUID &&
                        profile.configType.name == "VLESS" && profile.network == "tcp" &&
                        profile.security == "reality" && profile.serverPort == "443") {
                        // An opaque native failure is not a timeout. Test the running
                        // subscriber destination separately after returning the UI result.
                        val host = profile.server ?: return@withContext
                        connectionTestScope.launch diagnostic@ {
                            fun current() = probeEpoch.isCurrent(epoch) && lifecycleEpoch.isCurrent(session) &&
                                networkMonitor === monitor && monitor.isProbeCurrent(network) &&
                                getService() === service && !isReloading && currentConfig === profile &&
                                runningProfileGuid == MmkvManager.MEMBERSHIP_PROFILE_GUID &&
                                profile.server == host && profile.serverPort == "443"
                            if (!current()) return@diagnostic
                            val path = service.observeSubscriberPath(network.first, host, ::current)
                            ensureActive()
                            if (path != LocalProbeWindow.Observation.STALE && current()) {
                                LogUtil.i(AppConfig.TAG, "GLOBAL_SHIELD subscriber_path=${path.name} tunnel=UNVERIFIED")
                            }
                        }
                    }
                } else {
                    MessageHelper.sendMsg2UI(service, AppConfig.MSG_MEASURE_DELAY_CANCEL, "", requestId)
                }
                Unit
            }
        }.invokeOnCompletion { cause ->
            if (cause is CancellationException) {
                MessageHelper.sendMsg2UI(service, AppConfig.MSG_MEASURE_DELAY_CANCEL, "", requestId)
            }
        }
    }

    /**
     * Gets the current service instance.
     * @return The current service instance, or null if not available.
     */
    private fun observeShield(service: Service, event: ShieldLifecycleObserver.Event) {
        if (service !is CoreVpnService) return
        // Read OS flags at the event, not a cached value from another session.
        // Core measurement does not establish OS routing or DNS safety.
        LogUtil.i(AppConfig.TAG, ShieldLifecycleObserver.recordDiagnostic(event, service.shieldLockdownState(), android.os.SystemClock.elapsedRealtime()))
    }

    private fun getService(): Service? {
        return serviceControl?.get()?.getService()
    }

    /**
     * Core callback handler implementation for handling V2Ray core events.
     * Handles startup, shutdown, socket protection, and status emission.
     */
    private class CoreCallback : CoreCallbackHandler {
        /**
         * Called when V2Ray core starts up.
         * @return 0 for success, any other value for failure.
         */
        override fun startup(): Long {
            LogUtil.i(AppConfig.TAG, "StartCore-Manager: CoreCallback startup")
            return 0
        }

        /**
         * Called when V2Ray core shuts down.
         * @return 0 for success, any other value for failure.
         */
        override fun shutdown(): Long {
            LogUtil.i(AppConfig.TAG, "StartCore-Manager: CoreCallback shutdown")
            return 0
        }

        /**
         * Called when V2Ray core emits status information.
         * @param l Status code.
         * @param s Status message.
         * @return Always returns 0.
         */
        override fun onEmitStatus(l: Long, s: String?): Long {
            LogUtil.i(AppConfig.TAG, "StartCore-Manager: CoreCallback onEmitStatus code=$l")
            return 0
        }
    }

    /**
     * Process finder implementation for Xray core.
     * Uses ConnectivityManager to find the owning UID of a connection based on network parameters.
     */
    private class XrayProcessFinder(context: Context) : ProcessFinder {
        private val cm: ConnectivityManager? = context.getSystemService(ConnectivityManager::class.java)

        override fun findProcessByConnection(network: String, srcIP: String, srcPort: Long, destIP: String, destPort: Long): Long {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return -1L
            if (cm == null) return -1L
            val proto = when (network) {
                "tcp" -> OsConstants.IPPROTO_TCP
                "udp" -> OsConstants.IPPROTO_UDP
                else -> return -1L
            }

            if (destIP.isBlank() || destPort == 0L) {
                return -1L
            }

            return try {
                val uid = cm.getConnectionOwnerUid(
                    proto,
                    InetSocketAddress(srcIP, srcPort.toInt()),
                    InetSocketAddress(destIP, destPort.toInt())
                ).toLong()

                uid
            } catch (_: Exception) {
                -1L
            }
        }
    }

    /**
     * Broadcast receiver for handling messages sent to the service.
     * Handles registration, service control, and screen events.
     */
    private class ReceiveMessageHandler : BroadcastReceiver() {
        /**
         * Handles received broadcast messages.
         * Processes service control messages and screen state changes.
         * @param ctx The context in which the receiver is running.
         * @param intent The intent being received.
         */
        override fun onReceive(ctx: Context?, intent: Intent?) {
            val serviceControl = serviceControl?.get() ?: return
            when (intent?.getIntExtra("key", 0)) {
                AppConfig.MSG_REGISTER_CLIENT -> {
                    if (isRunning()) {
                        MessageHelper.sendMsg2UI(serviceControl.getService(), AppConfig.MSG_STATE_RUNNING, "")
                    } else {
                        MessageHelper.sendMsg2UI(serviceControl.getService(), AppConfig.MSG_STATE_NOT_RUNNING, "")
                    }
                }

                AppConfig.MSG_UNREGISTER_CLIENT -> {
                    // nothing to do
                }

                AppConfig.MSG_STATE_START -> {
                    // nothing to do
                }

                AppConfig.MSG_STATE_STOP -> {
                    LogUtil.i(AppConfig.TAG, "StartCore-Manager: Stop service")
                    serviceControl.stopService()
                }

                AppConfig.MSG_STATE_RESTART -> {
                    LogUtil.i(AppConfig.TAG, "StartCore-Manager: Restart service")
                    // The UI and daemon run in separate processes, so acknowledge the active
                    // daemon before stopping it instead of relying on possibly stale UI state.
                    if (isOrderedBroadcast) resultCode = Activity.RESULT_OK

                    val pendingResult = goAsync()
                    CoroutineScope(Dispatchers.Default).launch {
                        try {
                            serviceControl.stopService()
                            delay(500L)
                            LauncherManager.startService(serviceControl.getService())
                        } finally {
                            pendingResult.finish()
                        }
                    }
                }

                AppConfig.MSG_MEASURE_DELAY -> {
                    if (isOrderedBroadcast) resultCode = Activity.RESULT_OK
                    measureV2rayDelay(intent.getStringExtra("content").orEmpty())
                }
            }

            when (intent?.action) {
                Intent.ACTION_SCREEN_OFF -> {
                    LogUtil.i(AppConfig.TAG, "StartCore-Manager: Screen off")
                    NotificationManager.stopSpeedNotification()
                }

                Intent.ACTION_SCREEN_ON -> {
                    LogUtil.i(AppConfig.TAG, "StartCore-Manager: Screen on")
                    NotificationManager.startSpeedNotification()
                }
            }
        }
    }
}
