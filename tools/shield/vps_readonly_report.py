#!/usr/bin/env python3
"""Read-only, locally generated VPS diagnostics; no networking or upload."""
import argparse
import datetime
import json
import subprocess
import unittest
from unittest.mock import patch

UNITS = ("xray.service", "joker-activation.service", "joker-shield.service")
PORTS = (443, 8444)
STATES = {"active", "inactive", "failed", "activating", "deactivating", "reloading"}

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

def collect(node):
    units = {unit: unit_state(unit) for unit in UNITS}
    listeners = listener_states(*run(["ss", "-H", "-ltn"]))
    return {
        "schema": 1,
        "node": node,
        "observed_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "units": units,
        "local_tcp_listeners": listeners,
        "local_finding": classify(units, listeners),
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
    @patch(__name__ + ".run", return_value=(None, "private"))
    def test_report(self, _):
        report = collect("timeweb")
        self.assertEqual(report["tunnel"], "not_checked")
        self.assertEqual(report["external_reachability"], "not_checked")
        self.assertEqual(report["local_finding"], "insufficient_evidence")
        self.assertEqual(report["recovery_action"], "none")
        self.assertNotIn("private", json.dumps(report))

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node", choices=("timeweb", "vdshaus"))
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        result = unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
        return 0 if result.wasSuccessful() else 1
    if not args.node:
        parser.error("--node required")
    print(json.dumps(collect(args.node), sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
