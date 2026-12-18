"""Narrow source regression checks; not an audit of native or runtime logs."""
from pathlib import Path
import re
import unittest

SOURCE = Path(__file__).resolve().parents[2] / (
    "V2rayNG/app/src/main/java/com/v2ray/ang/core/CoreServiceManager.kt"
)

class DiagnosticPrivacyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = SOURCE.read_text(encoding="utf-8")
        cls.logs = "\n".join(line for line in cls.source.splitlines()
                             if "LogUtil." in line and not line.lstrip().startswith("//"))

    def test_no_profile_name_or_native_status_text(self):
        for token in ("${config.remarks}", "onEmitStatus $s"):
            self.assertNotIn(token, self.logs)

    def test_no_connection_metadata(self):
        for token in ("$srcIP", "$destIP", "$srcPort", "$destPort", "$uid"):
            self.assertNotIn(token, self.logs)

    def test_no_exception_object_in_core_logs(self):
        self.assertIsNone(re.search(r",\s*e\s*\)\s*$", self.logs, re.M))

    def test_no_raw_exception_message_in_start_reload_ui(self):
        self.assertNotIn("e.message", self.source)
        self.assertIn('val message = "Failed to start VPN core"', self.source)
        self.assertIn('val message = "Failed to reload VPN core"', self.source)

class RuntimeLockdownObservationTests(unittest.TestCase):
    def test_core_events_read_live_vpn_service_flags(self):
        source = SOURCE.read_text(encoding="utf-8")
        observer = source.split("private fun observeShield(service: Service", 1)[1].split("private fun getService()", 1)[0]
        self.assertIn("if (service !is CoreVpnService) return", observer)
        self.assertIn("service.shieldLockdownState()", observer)
        self.assertNotIn("Lockdown.UNKNOWN", observer)

    def test_service_observation_is_version_guarded_and_read_only(self):
        source = (SOURCE.parent.parent / "service" / "CoreVpnService.kt").read_text(encoding="utf-8")
        flags = source.split("internal fun shieldLockdownState()", 1)[1].split("private fun observeShield", 1)[0]
        for token in ("Build.VERSION_CODES.Q", "runCatching { isAlwaysOn }.getOrNull()",
                      "runCatching { isLockdownEnabled }.getOrNull()", "Lockdown.UNKNOWN"):
            self.assertIn(token, flags)
        self.assertNotIn("setAlwaysOn", flags)
        self.assertNotIn("setLockdown", flags)

class MonitorSessionGuardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = SOURCE.read_text(encoding="utf-8")
        cls.monitor = source.split("private fun startNetworkMonitor(service: Service) {", 1)[1].split("private fun reloadCore()", 1)[0]

    def test_monitor_binds_to_original_service_and_epoch(self):
        self.assertIn("val epoch = lifecycleEpoch.capture()", self.monitor)
        self.assertIn("lifecycleEpoch.isCurrent(epoch)", self.monitor)
        self.assertIn("serviceControl?.get() === control && getService() === service", self.monitor)

    def test_all_monitor_callbacks_check_session(self):
        self.assertIn("if (monitorIsCurrent()) control.setUnderlyingNetworks(networks)", self.monitor)
        self.assertIn("onHandover = { if (monitorIsCurrent()) reloadCore() }", self.monitor)
        self.assertIn("if (monitorIsCurrent()) {\n                    probeEpoch.invalidate()", self.monitor)

class RecoveryCancellationWiringTests(unittest.TestCase):
    def test_cancel_on_new_service_and_session_start(self):
        source = SOURCE.read_text(encoding="utf-8")
        setter = source.split("var serviceControl:", 1)[1].split("fun isRunning()", 1)[0]
        self.assertIn("if (field?.get() !== value?.get()) shieldRecoveryAdmission.cancel()", setter)
        start = source.split("fun startCoreLoop(", 1)[1].split("private fun doStartCoreLoop", 1)[0]
        self.assertIn("lifecycleEpoch.invalidate()\n        shieldRecoveryAdmission.cancel()", start)

    def test_cancel_before_stop_and_reload(self):
        source = SOURCE.read_text(encoding="utf-8")
        stop = source.split("fun stopCoreLoop(): Boolean {", 1)[1].split("private fun startNetworkMonitor", 1)[0]
        self.assertIn("lifecycleEpoch.invalidate()\n        shieldRecoveryAdmission.cancel()", stop)
        self.assertLess(stop.index("shieldRecoveryAdmission.cancel()"), stop.index("getService() ?: return false"))
        reload = source.split("private fun reloadCore(): Boolean {", 1)[1].split("reloadGate.release()", 1)[0]
        self.assertIn("shieldRecoveryAdmission.cancel()\n            probeEpoch.invalidate()", reload)

    def test_cancel_only_on_current_monitor_topology(self):
        source = SOURCE.read_text(encoding="utf-8")
        topology = source.split("onTopologyChanged = { available ->", 1)[1].split(").also", 1)[0]
        self.assertIn("if (monitorIsCurrent()) {\n                    probeEpoch.invalidate()\n                    shieldRecoveryAdmission.cancel()", topology)

    def test_runtime_cancels_the_combined_decision_bridge(self):
        source = SOURCE.read_text(encoding="utf-8")
        self.assertIn("private val shieldRecoveryAdmission = RecoveryDecisionBridge()", source)
        self.assertNotIn("SignedRecoveryAdmission()", source)

    def test_no_live_admission_or_switch_enabled(self):
        source = SOURCE.read_text(encoding="utf-8")
        self.assertNotIn("shieldRecoveryAdmission.issue(", source)
        self.assertNotIn("shieldRecoveryAdmission.consume(", source)

class LocalCoreObservationWiringTests(unittest.TestCase):
    def test_only_current_vpn_probe_records_unverified_measurement(self):
        source = SOURCE.read_text(encoding="utf-8")
        measure = source.split("private fun measureV2rayDelay(", 1)[1].split("private fun observeShield(", 1)[0]
        self.assertIn("val observationToken = localCoreObservation.capture()", measure)
        self.assertIn("probeEpoch.isCurrent(epoch) && getService() === service", measure)
        self.assertIn("if (service is CoreVpnService)", measure)
        self.assertIn("localCoreObservation.recordFresh(observationToken, time >= 0, measuredAt, now)", measure)
        self.assertLess(measure.index("val measuredAt ="), measure.index("SpeedtestManager.getRemoteIPInfo()"))
        self.assertLess(measure.index("probeEpoch.invalidate()"), measure.index("val epoch = probeEpoch.capture()"))
        self.assertLess(measure.index("localCoreObservation.invalidate()"), measure.index("val observationToken = localCoreObservation.capture()"))
        self.assertIn("tunnel=UNVERIFIED", measure)

    def test_context_changes_clear_local_observation(self):
        source = SOURCE.read_text(encoding="utf-8")
        for start, end in (("var serviceControl:", "fun isRunning()"),
                           ("fun startCoreLoop(", "private fun doStartCoreLoop"),
                           ("fun stopCoreLoop()", "private fun startNetworkMonitor"),
                           ("onTopologyChanged = { available ->", ").also"),
                           ("private fun reloadCore()", "reloadGate.release()")):
            block = source.split(start, 1)[1].split(end, 1)[0]
            self.assertIn("localCoreObservation.invalidate()", block)


class ReloadResultGuardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = SOURCE.read_text(encoding="utf-8")
        cls.reload = source.split("private fun reloadCore(): Boolean {", 1)[1].split("reloadGate.release()", 1)[0]

    def test_reload_success_rechecks_session_and_running_core(self):
        after_launch = self.reload.split("launchCore(service, tunFd, guid, isReload = true)", 1)[1]
        before_success = after_launch.split("ShieldLifecycleObserver.Event.RELOAD_SUCCEEDED", 1)[0]
        self.assertIn("if (!stillCurrent() || !isRunning()) return false", before_success)

    def test_reload_failure_rechecks_session_before_reporting(self):
        failure = self.reload.split("catch (e: Exception)", 1)[1]
        before_failure = failure.split("ShieldLifecycleObserver.Event.RELOAD_FAILED", 1)[0]
        self.assertIn("if (!stillCurrent()) return false", before_failure)

class ConfigDiagnosticPrivacyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = SOURCE.with_name("CoreConfigManager.kt").read_text(encoding="utf-8")

    def test_config_parser_errors_are_generic(self):
        self.assertNotIn("e.message", self.source)
        self.assertNotIn('config", e)', self.source)
        self.assertNotIn('speedtest", e)', self.source)

    def test_outbound_labels_not_in_diagnostics(self):
        # All logging calls, including multiline calls, in this specific file.
        for call in re.findall(r'LogUtil\.[ewid]\([^)]*\)', self.source, re.S):
            self.assertNotIn("${resolvedOutbound.tag}", call)
            self.assertNotIn("$outboundTag", call)

class VpnStartPreflightTests(unittest.TestCase):
    def test_selected_profile_is_checked_before_interface(self):
        source = (SOURCE.parent.parent / "service" / "CoreVpnService.kt").read_text(encoding="utf-8")
        setup = source.split("private fun setupVpnService(): Boolean {", 1)[1].split("private fun configureVpnService()", 1)[0]
        self.assertIn("val selected = MmkvManager.getSelectServer()", setup)
        guard = setup.split("if (selected.isNullOrBlank() || MmkvManager.decodeServerConfig(selected) == null) {", 1)[1].split("}", 1)[0]
        self.assertIn("return false", guard)
        self.assertLess(setup.index("MmkvManager.decodeServerConfig(selected)"), setup.index("if (configureVpnService()"))
        self.assertLess(setup.index("MmkvManager.decodeServerConfig(selected)"), setup.index("runTun2socks()"))
        self.assertNotIn("$selected", guard)

    def test_failed_setup_does_not_start_native_core(self):
        source = (SOURCE.parent.parent / "service" / "CoreVpnService.kt").read_text(encoding="utf-8")
        startup = source.split("override fun onStartCommand(", 1)[1].split("override fun getService()", 1)[0]
        guard = startup.split("if (!setupVpnService()) {", 1)[1].split("}", 1)[0]
        for token in ("stopSelf()", "return START_NOT_STICKY", "Event.START_FAILED"):
            self.assertIn(token, guard)
        self.assertLess(startup.index("return START_NOT_STICKY", startup.index("if (!setupVpnService())")), startup.index("startVpnCore()"))

class VpnStartResultTests(unittest.TestCase):
    def test_android_restart_policy_depends_on_actual_start_result(self):
        source = (SOURCE.parent.parent / "service" / "CoreVpnService.kt").read_text(encoding="utf-8")
        startup = source.split("override fun onStartCommand(", 1)[1].split("override fun getService()", 1)[0]
        self.assertIn("return if (startVpnCore()) START_STICKY else START_NOT_STICKY", startup)
        core = source.split("private fun startVpnCore(): Boolean {", 1)[1].split("override fun stopService()", 1)[0]
        for marker in ("if (!::mInterface.isInitialized)", "if (!CoreServiceManager.startCoreLoop(mInterface))"):
            failure = core.split(marker, 1)[1].split("}", 1)[0]
            self.assertIn("stopAllService()", failure)
            self.assertIn("return false", failure)
            self.assertIn("Event.START_FAILED", failure)
        self.assertLess(core.index("Event.CORE_STARTED"), core.index("return true"))

class VpnDuplicateStartTests(unittest.TestCase):
    def test_running_core_returns_before_system_reset_and_interface_setup(self):
        source = (SOURCE.parent.parent / "service" / "CoreVpnService.kt").read_text(encoding="utf-8")
        startup = source.split("override fun onStartCommand(", 1)[1].split("override fun getService()", 1)[0]
        condition = "if (isRunning && ::mInterface.isInitialized && CoreServiceManager.isRunning())"
        guard = startup.split(condition, 1)[1].split("}", 1)[0]
        self.assertIn("return START_STICKY", guard)
        for token in ("unlockStart()", "tryLockStart()", "setupVpnService()", "startVpnCore()"):
            self.assertLess(startup.index(condition), startup.index(token))
            self.assertNotIn(token, guard)
        self.assertLess(startup.index("NotificationManager.ensureForeground()"), startup.index(condition))

class VpnUnexpectedDestroyTests(unittest.TestCase):
    def test_destroy_of_active_service_requests_native_cleanup_before_interface_close(self):
        source = (SOURCE.parent.parent / "service" / "CoreVpnService.kt").read_text(encoding="utf-8")
        destroy = source.split("override fun onDestroy()", 1)[1].split("override fun onStartCommand", 1)[0]
        self.assertIn("if (isRunning)", destroy)
        self.assertIn("stopAllService(isForced = false)", destroy)
        self.assertLess(destroy.index("stopAllService(isForced = false)"), destroy.index("finally"))
        self.assertLess(destroy.index("finally"), destroy.index("mInterface.close()"))
        self.assertNotIn("stopSelf()", destroy)
        cleanup = source.split("private fun stopAllService(", 1)[1].split("internal fun shieldLockdownState()", 1)[0]
        self.assertLess(cleanup.index("isRunning = false"), cleanup.index("CoreServiceManager.stopCoreLoop()"))
        self.assertLess(cleanup.index("CoreServiceManager.stopCoreLoop()"), cleanup.index("if (isForced)"))

class NativeMutationAdmissionWiringTests(unittest.TestCase):
    def test_start_releases_exact_admission_in_finally(self):
        source = SOURCE.read_text(encoding="utf-8")
        start = source.split("fun startCoreLoop(", 1)[1].split("private fun startCoreLoopAdmitted", 1)[0]
        self.assertIn("nativeOperations.tryBegin(NativeOperationGate.Kind.START) ?: return false", start)
        self.assertLess(start.index("nativeOperations.tryBegin"), start.index("startCoreLoopAdmitted(vpnInterface)"))
        self.assertIn("finally {\n            nativeOperations.finish(operation)", start)

    def test_stop_reserves_before_cleanup_and_waits_for_exclusive_admission(self):
        source = SOURCE.read_text(encoding="utf-8")
        stop = source.split("fun stopCoreLoop(): Boolean {", 1)[1].split("private fun stopCoreLoopAdmitted", 1)[0]
        self.assertLess(stop.index("nativeOperations.requestStop()"), stop.index("stopCoreLoopAdmitted()"))
        self.assertLess(stop.index("nativeOperations.tryBeginStop(operation)"), stop.index("coreController.stopLoop()"))
        self.assertLess(stop.index("if (isRunning()) {", stop.index("coreController.stopLoop()")), stop.index("nativeOperations.finish(operation)"))
        self.assertNotIn("nativeOperations.finish(operation)", stop.split("catch (_: Exception)", 1)[1])

    def test_reload_acquires_admission_and_releases_in_finally(self):
        source = SOURCE.read_text(encoding="utf-8")
        reload = source.split("private fun reloadCore(): Boolean {", 1)[1].split("fun queryAllOutboundTrafficStats", 1)[0]
        self.assertLess(reload.index("nativeOperations.tryBegin(NativeOperationGate.Kind.RELOAD)"), reload.index("coreController.stopLoop()"))
        self.assertIn("finally {\n            nativeOperations.finish(operation)\n            reloadGate.release()", reload)

class AppRoutingWiringTests(unittest.TestCase):
    def test_builder_uses_explicit_plan_and_safe_empty_include_fallback(self):
        source = (SOURCE.parent.parent / "service" / "CoreVpnService.kt").read_text(encoding="utf-8")
        routing = source.split("private fun configurePerAppProxy(builder: Builder)", 1)[1].split("private fun runTun2socks", 1)[0]
        self.assertIn("AppRoutingPlan.create(", routing)
        self.assertIn("AppRoutingPlan.Mode.EXCLUDE -> builder.addDisallowedApplication(packageName)", routing)
        self.assertIn("AppRoutingPlan.Mode.INCLUDE -> builder.addAllowedApplication(packageName)", routing)
        self.assertIn("if (plan.mode == AppRoutingPlan.Mode.INCLUDE && applied == 0)", routing)
        self.assertIn("builder.addDisallowedApplication(BuildConfig.APPLICATION_ID)", routing)
        self.assertNotIn("encodeSettings", routing)

    def test_both_routing_switches_request_reapplication(self):
        source = (SOURCE.parent.parent / "ui" / "perappproxy" / "PerAppProxyViewModel.kt").read_text(encoding="utf-8")
        for method, key in (("setPerAppProxyEnabled", "PREF_PER_APP_PROXY"),
                            ("setBypassAppsEnabled", "PREF_BYPASS_APPS")):
            block = source.split("fun " + method + "(enabled: Boolean)", 1)[1].split("\n    }", 1)[0]
            self.assertLess(block.index("MmkvManager.encodeSettings(AppConfig." + key),
                            block.index("SettingsChangeManager.makeRestartService()"))

    def test_home_shortcut_is_explicit_and_does_not_change_routing(self):
        source = (SOURCE.parent.parent / "ui" / "main" / "JokerEntryScreen.kt").read_text(encoding="utf-8")
        dialog = source.split("if (showExceptionsInfo)", 1)[1].split("var showSupport", 1)[0]
        self.assertIn("onNavigate(MainDestination.PerAppProxy)", dialog)
        self.assertIn("enabled = !running", dialog)
        self.assertNotIn("encodeSettings", dialog)

class RetainedVpnRecoveryTests(unittest.TestCase):
    def test_stopped_core_recovery_requires_same_valid_vpn_interface(self):
        source = SOURCE.read_text(encoding="utf-8")
        reload = source.split("private fun reloadCore(): Boolean {", 1)[1].split("fun queryAllOutboundTrafficStats", 1)[0]
        self.assertIn("service is CoreVpnService &&", reload)
        self.assertIn("currentVpnInterface === retainedInterface", reload)
        self.assertIn("retainedInterface.fileDescriptor.valid()", reload)
        self.assertIn("if (!isRunning() && !retainedVpnAvailable()) return false", reload)
        self.assertIn("if (service is CoreVpnService && !retainedVpnAvailable()) return false", reload)
        self.assertNotIn("builder.establish()", reload)

    def test_recovery_checks_admission_and_reports_only_current_success(self):
        source = SOURCE.read_text(encoding="utf-8")
        reload = source.split("private fun reloadCore(): Boolean {", 1)[1].split("fun queryAllOutboundTrafficStats", 1)[0]
        self.assertIn("nativeOperations.mayContinue(operation)", reload)
        self.assertIn("if (isRunning()) coreController.stopLoop()", reload)
        self.assertLess(reload.index("if (!stillCurrent() || !isRunning()) return false"),
                        reload.index("MessageHelper.sendMsg2UI(service, AppConfig.MSG_STATE_START_SUCCESS"))
        self.assertIn("if (recoveringStoppedCore)", reload)

class BoundedHandoverRetryTests(unittest.TestCase):
    def test_retry_limit_and_generation_checks(self):
        monitor = (SOURCE.parent.parent / "service" / "NetworkMonitor.kt").read_text(encoding="utf-8")
        retry = monitor.split("for (waitMs in listOf(2000L, 5000L))", 1)[1]
        guard = "!registered || !upstream.isCurrent(network, ticket) || !shouldRetryHandover()"
        self.assertEqual(retry.count(guard), 2)
        self.assertLess(retry.index(guard), retry.index("kotlinx.coroutines.delay(waitMs)"))
        self.assertLess(retry.rindex(guard), retry.index("onHandover()"))

    def test_retry_requires_current_vpn_session_and_stopped_core(self):
        source = SOURCE.read_text(encoding="utf-8")
        callback = source.split("shouldRetryHandover = {", 1)[1].split("onTopologyChanged", 1)[0]
        for token in ("monitorIsCurrent()", "service is CoreVpnService", "!isRunning()",
                      "descriptor.fileDescriptor.valid()", "runningProfileGuid != null"):
            self.assertIn(token, callback)

class SubscriberPathTests(unittest.TestCase):
    def test_only_running_membership_after_failure(self):
        src = SOURCE.read_text(encoding="utf-8")
        measure = src.split("private fun measureV2rayDelay(", 1)[1].split("private fun observeShield(", 1)[0]
        self.assertLess(measure.index("MSG_MEASURE_DELAY_RESULT"), measure.index("observeSubscriberPath("))
        for token in ("service is CoreVpnService && time < 0", "runningProfileGuid == MmkvManager.MEMBERSHIP_PROFILE_GUID",
                      "monitor.isProbeCurrent(network)", "currentConfig === profile", "lifecycleEpoch.isCurrent(session)",
                      "profile.serverPort == \"443\"", "connectionTestScope.launch diagnostic@",
                      "path != LocalProbeWindow.Observation.STALE && current()"):
            self.assertIn(token, measure)
        self.assertNotIn("decodeServerConfig", measure)
        self.assertNotIn("reloadCore(", measure)

    def test_no_http_or_credentials_on_control(self):
        vpn = (SOURCE.parent.parent / "service" / "CoreVpnService.kt").read_text(encoding="utf-8")
        probe = vpn.split("internal suspend fun observeSubscriberPath", 1)[1].split("override fun vpnProtect", 1)[0]
        for token in ("!protect(socket)", "network.bindSocket(socket)", "continuation.invokeOnCancellation",
                      "withTimeoutOrNull(4500L)", 'endpointIdentificationAlgorithm = "HTTPS"',
                      "tls.startHandshake()", "catch (_: SocketTimeoutException)", "java.net.Proxy.NO_PROXY"):
            self.assertIn(token, probe)
        self.assertLess(probe.index("!protect(socket)"), probe.index("network.bindSocket(socket)"))
        self.assertLess(probe.index("network.bindSocket(socket)"), probe.index("attempt(socket)"))
        for token in ("MembershipToken", "outputStream", "getByName(", "getOutputStream", "password",
                      "Authorization", "trustAll", "issue(", "beginVerification(", "e.message"):
            self.assertNotIn(token, probe)

if __name__ == "__main__":
    unittest.main()
