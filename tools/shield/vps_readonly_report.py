#!/usr/bin/env python3
"""Read-only, locally generated VPS diagnostics; no networking or upload."""
import argparse
import datetime
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

UNITS = ("xray.service", "joker-activation.service", "joker-shield.service")
PORTS = (443, 8444)
MAX_HEALTH_AGE_SECONDS = 240  # Same freshness window as activation/control_status.py.
MAX_HEALTH_BYTES = 32768
STATES = {"active", "inactive", "failed", "activating", "deactivating", "reloading"}
SHIELD_REQUIRED_CHECKS = (
    "activation_service",
    "primary_api_https", "primary_local_tcp", "reserve_local_tcp",
    "sync_last_result", "sync_recent", "sync_timer", "xray_container",
)

def run(args):
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=5,
                                check=False)
        return result.returncode, result.stdout
    except (OSError, subprocess.TimeoutExpired, UnicodeError):
        return None, ""

def unit_state(unit):
    code, out = run(["systemctl", "show", "--property=LoadState",
                     "--property=ActiveState", unit])
    if code != 0:
        return "unknown"
    fields = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
    if fields.get("LoadState") == "not-found":
        return "not_found"
    state = fields.get("ActiveState")
    return state if fields.get("LoadState") == "loaded" and state in STATES else "unknown"

def listener_states(code, out):
    if code != 0:
        return {str(p): None for p in PORTS}
    found = set()
    for line in out.splitlines():
        fields = line.split()
        if len(fields) < 5 or fields[0] != "LISTEN":
            return {str(p): None for p in PORTS}
        port = fields[3].rsplit(":", 1)[-1]
        if not port.isascii() or not port.isdecimal():
            return {str(p): None for p in PORTS}
        found.add(int(port))
    return {str(p): p in found for p in PORTS}

def classify(units, listeners):
    """Interpret only local state; never authorize or perform recovery."""
    xray = units.get("xray.service")
    listener = listeners.get("443")
    if xray not in STATES | {"not_found"} or type(listener) is not bool:
        return "insufficient_evidence"
    if xray in {"activating", "deactivating", "reloading"}:
        return "xray_transitional"
    if xray == "active":
        return "xray_active_listener_present" if listener else "xray_active_listener_missing"
    return "listener_present_xray_not_active" if listener else "xray_not_active_no_listener"

def classify_shield_health(unit_state, health, now=None, *, activation_state="unknown"):
    """Classify a sanitized monitor result without copying raw evidence."""
    if health is None:
        return "not_checked"
    if type(health) is not dict or type(health.get("checks")) is not dict:
        return "insufficient_evidence"
    status = health.get("status")
    if status not in ("OK", "HEALTHY", "DEGRADED", "FAILED"):
        return "insufficient_evidence"
    reachability = health.get("endpoint_reachability")
    checked_at = reachability.get("checked_at_unix") if type(reachability) is dict else None
    if type(checked_at) is not int or checked_at <= 0:
        return "insufficient_evidence"
    if now is None:
        now = int(datetime.datetime.now(datetime.timezone.utc).timestamp())
    oldest_observation = checked_at
    if "observation_started_unix_ns" in health:
        started_ns = health["observation_started_unix_ns"]
        if type(started_ns) is not int or started_ns <= 0:
            return "insufficient_evidence"
        started = started_ns // 1_000_000_000
        # The endpoint probe timestamps are rounded down to whole seconds.
        if not 0 < started <= checked_at:
            return "insufficient_evidence"
        oldest_observation = started
    if not oldest_observation <= checked_at <= now or now - oldest_observation > MAX_HEALTH_AGE_SECONDS:
        return "stale_monitor_evidence"
    checks = health["checks"]
    if any(type(checks.get(name)) is not bool for name in SHIELD_REQUIRED_CHECKS):
        return "insufficient_evidence"
    monitored_activation = checks["activation_service"]
    if activation_state in {"activating", "deactivating", "reloading"}:
        return "activation_transitional"
    if activation_state in {"active", "inactive", "failed", "not_found"}:
        if monitored_activation != (activation_state == "active"):
            return "activation_state_disagrees_with_monitor"
    primary_https = checks["primary_api_https"]
    primary_tcp = checks["primary_local_tcp"]
    reserve_tcp = checks["reserve_local_tcp"]
    sync_ok = checks["sync_last_result"] and checks["sync_recent"] and checks["sync_timer"]
    xray_ok = checks["xray_container"]
    if monitored_activation and primary_https and primary_tcp and sync_ok and xray_ok:
        if status in ("DEGRADED", "FAILED"):
            return "degraded_unclassified"
        if unit_state == "failed":
            return "healthy_result_but_systemd_failed"
        return ("local_monitor_healthy" if activation_state == "active"
                else "monitor_healthy_activation_unconfirmed")
    if not primary_https and not primary_tcp and reserve_tcp and sync_ok and xray_ok:
        return ("primary_path_degraded_reserve_available_systemd_failed"
                if unit_state == "failed"
                else "primary_path_degraded_reserve_available")
    if not primary_tcp and not reserve_tcp:
        return "all_local_endpoint_paths_unavailable"
    if not primary_https and primary_tcp:
        return "primary_tls_degraded"
    return "degraded_unclassified"

def load_health(path):
    """Load a small regular local JSON file; never follow a symlink."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        meta = os.fstat(handle.fileno())
        if (not stat.S_ISREG(meta.st_mode) or meta.st_mode & 0o077
                or not 2 <= meta.st_size <= MAX_HEALTH_BYTES):
            raise ValueError("unsafe shield health file")
        raw = handle.read(MAX_HEALTH_BYTES + 1)
    if len(raw) > MAX_HEALTH_BYTES:
        raise ValueError("oversized shield health file")
    value = json.loads(raw.decode("utf-8"))
    if type(value) is not dict:
        raise ValueError("invalid shield health JSON")
    return value

def collect(node, health=None):
    units = {unit: unit_state(unit) for unit in UNITS}
    listeners = listener_states(*run(["ss", "-H", "-ltn"]))
    return {
        "schema": 2,
        "node": node,
        "observed_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "units": units,
        "local_tcp_listeners": listeners,
        "local_finding": classify(units, listeners),
        "shield_finding": classify_shield_health(
            units.get("joker-shield.service"), health,
            activation_state=units.get("joker-activation.service", "unknown")),
        "recovery_action": "none",
        "external_reachability": "not_checked",
        "tunnel": "not_checked"
    }

class Tests(unittest.TestCase):
    def test_listener(self):
        self.assertEqual(listener_states(0, "LISTEN 0 128 127.0.0.1:443 0.0.0.0:*"),
                         {"443": True, "8444": False})
    def test_empty(self):
        self.assertEqual(listener_states(0, ""), {"443": False, "8444": False})
    def test_error(self):
        self.assertEqual(listener_states(1, "private error"), {"443": None, "8444": None})
    def test_malformed(self):
        self.assertEqual(listener_states(0, "unrecognized"), {"443": None, "8444": None})
    @patch(__name__ + ".run", return_value=(0, "LoadState=loaded\nActiveState=active\n"))
    def test_unit(self, _):
        self.assertEqual(unit_state("xray.service"), "active")
    @patch(__name__ + ".run", return_value=(0, "LoadState=not-found\nActiveState=inactive\n"))
    def test_missing(self, _):
        self.assertEqual(unit_state("xray.service"), "not_found")
    @patch(__name__ + ".run", return_value=(0, "LoadState=loaded\nActiveState=private\n"))
    def test_unknown(self, _):
        self.assertEqual(unit_state("xray.service"), "unknown")
    def test_local_classification_never_authorizes_recovery(self):
        base = {unit: "active" for unit in UNITS}
        cases = (
            ("active", True, "xray_active_listener_present"),
            ("active", False, "xray_active_listener_missing"),
            ("inactive", True, "listener_present_xray_not_active"),
            ("failed", False, "xray_not_active_no_listener"),
            ("activating", True, "xray_transitional"),
            ("unknown", True, "insufficient_evidence"),
            ("active", None, "insufficient_evidence"),
        )
        for state, listener, expected in cases:
            with self.subTest(state=state, listener=listener):
                units = dict(base, **{"xray.service": state})
                self.assertEqual(classify(units, {"443": listener}), expected)
    def test_shield_degraded_primary_with_reserve_is_not_server_outage(self):
        health = {"status": "DEGRADED", "endpoint_reachability": {"checked_at_unix": 1000}, "checks": {
            "activation_service": True, "primary_api_https": False, "primary_local_tcp": False,
            "reserve_local_tcp": True, "sync_last_result": True,
            "sync_recent": True, "sync_timer": True, "xray_container": True,
        }}
        self.assertEqual(
            classify_shield_health("failed", health, now=1000),
            "primary_path_degraded_reserve_available_systemd_failed")
        self.assertEqual(
            classify_shield_health("active", health, now=1000),
            "primary_path_degraded_reserve_available")
    def test_shield_health_failure_matrix(self):
        base = {
            "activation_service": True, "primary_api_https": True, "primary_local_tcp": True,
            "reserve_local_tcp": True, "sync_last_result": True,
            "sync_recent": True, "sync_timer": True, "xray_container": True,
        }
        cases = (
            ("OK", dict(base), "local_monitor_healthy"),
            ("DEGRADED", dict(base), "degraded_unclassified"),
            ("FAILED", dict(base), "degraded_unclassified"),
            ("DEGRADED", dict(base, primary_api_https=False), "primary_tls_degraded"),
            ("DEGRADED", dict(base, primary_local_tcp=False, reserve_local_tcp=False),
             "all_local_endpoint_paths_unavailable"),
            ("DEGRADED", dict(base, sync_recent=False), "degraded_unclassified"),
        )
        for status, checks, expected in cases:
            with self.subTest(expected=expected):
                self.assertEqual(
                    classify_shield_health("active", {
                        "status": status, "checks": checks,
                        "endpoint_reachability": {"checked_at_unix": 1000},
                    }, now=1000, activation_state="active"),
                    expected)
    def test_shield_health_rejects_missing_or_non_boolean_checks(self):
        self.assertEqual(classify_shield_health("failed", None), "not_checked")
        self.assertEqual(classify_shield_health("failed", {}), "insufficient_evidence")
        health = {"status": "DEGRADED", "endpoint_reachability": {"checked_at_unix": 1000},
                  "checks": {name: True for name in SHIELD_REQUIRED_CHECKS}}
        health["checks"]["primary_api_https"] = 1
        self.assertEqual(classify_shield_health("failed", health, now=1000),
                         "insufficient_evidence")
    def test_monitor_uses_observation_time_even_if_file_is_recent(self):
        health = {
            "status": "OK",
            "checks": {name: True for name in SHIELD_REQUIRED_CHECKS},
            "endpoint_reachability": {"checked_at_unix": 1000},
        }
        with tempfile.TemporaryDirectory() as directory:
            copy = Path(directory) / "recent-copy.json"
            copy.write_text(json.dumps(health), encoding="utf-8")
            copy.chmod(0o600)
            self.assertEqual(classify_shield_health("active", load_health(copy), now=1241),
                             "stale_monitor_evidence")
        self.assertEqual(classify_shield_health("active", health, now=999),
                         "stale_monitor_evidence")
        self.assertEqual(classify_shield_health("active", health, now=1240, activation_state="active"),
                         "local_monitor_healthy")
        for timestamp in (True, "1000", None):
            health["endpoint_reachability"]["checked_at_unix"] = timestamp
            self.assertEqual(classify_shield_health("active", health, now=1000),
                             "insufficient_evidence")
        health["status"] = []
        self.assertEqual(classify_shield_health("active", health, now=1000),
                         "insufficient_evidence")

    def test_current_activation_service_contradicts_monitor_until_recovery(self):
        health = {
            "status": "OK",
            "checks": {name: True for name in SHIELD_REQUIRED_CHECKS},
            "endpoint_reachability": {"checked_at_unix": 1000},
        }
        cases = (
            ("failed", "activation_state_disagrees_with_monitor"),
            ("inactive", "activation_state_disagrees_with_monitor"),
            ("not_found", "activation_state_disagrees_with_monitor"),
            ("activating", "activation_transitional"),
            ("unknown", "monitor_healthy_activation_unconfirmed"),
            ("active", "local_monitor_healthy"),
        )
        for state, expected in cases:
            with self.subTest(state=state):
                self.assertEqual(classify_shield_health("active", health, now=1000,
                                                       activation_state=state), expected)
        health["checks"]["activation_service"] = False
        self.assertEqual(classify_shield_health("active", health, now=1000,
                                               activation_state="active"),
                         "activation_state_disagrees_with_monitor")
        self.assertEqual(classify_shield_health("active", health, now=1000,
                                               activation_state="failed"),
                         "degraded_unclassified")

    @patch(__name__ + ".run")
    def test_report_does_not_authorize_recovery_when_monitor_disagrees(self, command):
        def fake(args):
            if args[0] == "ss":
                return 0, "LISTEN 0 128 127.0.0.1:443 0.0.0.0:*"
            state = "failed" if args[-1] == "joker-activation.service" else "active"
            return 0, f"LoadState=loaded\nActiveState={state}\n"

        command.side_effect = fake
        now = int(datetime.datetime.now(datetime.timezone.utc).timestamp())
        health = {
            "status": "OK",
            "checks": {name: True for name in SHIELD_REQUIRED_CHECKS},
            "endpoint_reachability": {"checked_at_unix": now},
        }
        report = collect("timeweb", health)
        self.assertEqual(report["shield_finding"], "activation_state_disagrees_with_monitor")
        self.assertEqual(report["recovery_action"], "none")
        self.assertEqual(report["external_reachability"], "not_checked")
        self.assertEqual(report["tunnel"], "not_checked")

    def test_monitor_ages_all_checks_from_start_when_available(self):
        health = {
            "status": "OK",
            "checks": {name: True for name in SHIELD_REQUIRED_CHECKS},
            "endpoint_reachability": {"checked_at_unix": 1240},
            "observation_started_unix_ns": 1000_250_000_000,
        }
        def finding(now):
            return classify_shield_health("active", health, now=now,
                                          activation_state="active")

        self.assertEqual(finding(1241), "stale_monitor_evidence")
        self.assertEqual(finding(1240), "local_monitor_healthy")
        for invalid_start in (True, None, "1000000000000", 1241_000_000_000):
            with self.subTest(invalid_start=invalid_start):
                health["observation_started_unix_ns"] = invalid_start
                self.assertEqual(finding(1241), "insufficient_evidence")
        del health["observation_started_unix_ns"]
        self.assertEqual(finding(1241), "local_monitor_healthy")

    def test_health_file_rejects_symlink_fifo_and_oversized_input(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            regular = root / "health.json"
            regular.write_text("{}", encoding="utf-8")
            regular.chmod(0o600)
            self.assertEqual(load_health(regular), {})
            link = root / "link"
            link.symlink_to(regular)
            with self.assertRaises(OSError):
                load_health(link)
            fifo = root / "fifo"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                load_health(fifo)
            regular.write_bytes(b"x" * (MAX_HEALTH_BYTES + 1))
            with self.assertRaises(ValueError):
                load_health(regular)

    def test_health_file_requires_owner_only_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "health.json"
            path.write_text('{"status":"OK"}', encoding="utf-8")
            for mode in (0o640, 0o644, 0o620, 0o666):
                with self.subTest(mode=mode):
                    path.chmod(mode)
                    with self.assertRaises(ValueError):
                        load_health(path)
            path.chmod(0o600)
            self.assertEqual(load_health(path), {"status": "OK"})

    @patch(__name__ + ".run", return_value=(None, "private"))
    def test_report(self, _):
        report = collect("timeweb")
        self.assertEqual(report["tunnel"], "not_checked")
        self.assertEqual(report["external_reachability"], "not_checked")
        self.assertEqual(report["local_finding"], "insufficient_evidence")
        self.assertEqual(report["shield_finding"], "not_checked")
        self.assertEqual(report["recovery_action"], "none")
        self.assertNotIn("private", json.dumps(report))

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node", choices=("timeweb", "vdshaus"))
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--shield-health-file",
                        help="small local JSON output from the shield monitor")
    args = parser.parse_args()
    if args.self_test:
        result = unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
        return 0 if result.wasSuccessful() else 1
    if not args.node:
        parser.error("--node required")
    try:
        health = load_health(args.shield_health_file) if args.shield_health_file else None
    except (OSError, ValueError):
        parser.error("shield health file unavailable or invalid")
    print(json.dumps(collect(args.node, health), sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

