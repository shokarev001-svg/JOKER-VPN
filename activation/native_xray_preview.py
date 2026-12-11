"""Read-only native Xray migration preview. Never changes a server or ledger."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch

from vpn_sync import Xray, SyncError, TAG, ADDRESS, reconcile

CONFIG = Path("/etc/xray/config.json")
BINARY = "/usr/local/bin/xray"

class NativePreview(Xray):
    def __init__(self, config, runner=subprocess.run):
        super().__init__(runner)
        self.config = config

    def run(self, args, data=None):
        # Deny every command other than the two required read-only operations.
        if data is not None:
            raise SyncError("Read-only preview")
        if args == ["cat", "/opt/amnezia/xray/server.json"]:
            return json.dumps(self.config)
        if args != ["xray", "api", "inbounduser", "--server=" + ADDRESS, "-tag=" + TAG]:
            raise SyncError("Read-only preview")
        api = self.config.get("api", {})
        # Intentionally accept only an explicitly configured local API.
        if api.get("listen") != ADDRESS or "HandlerService" not in api.get("services", []):
            raise SyncError("Explicit local HandlerService required")
        try:
            result = self.runner([BINARY] + args[1:], capture_output=True,
                                 text=True, timeout=15)
        except (OSError, subprocess.TimeoutExpired):
            raise SyncError("Native API unavailable") from None
        if result.returncode:
            raise SyncError("Native API query failed")
        return result.stdout

def readiness(config):
    inbounds = config.get("inbounds", [])
    tagged = [i for i in inbounds if i.get("tag") == TAG]
    api = config.get("api", {})
    report = {
        "managed_inbound_present": len(tagged) == 1,
        "explicit_local_handler_api": (api.get("listen") == ADDRESS
                                        and "HandlerService" in api.get("services", [])),
        "production_ready": False,
    }
    try:
        NativePreview(config).flow()
        report["static_config_compatible"] = True
    except (SyncError, ValueError, TypeError, KeyError, AttributeError):
        report["static_config_compatible"] = False
    return report

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", help="Protected test copy of activation ledger; read-only")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(PreviewTests)
        return 0 if unittest.TextTestRunner().run(suite).wasSuccessful() else 1
    try:
        config = json.loads(CONFIG.read_text())
        report = readiness(config)
        if args.database and all(report[k] for k in (
                "managed_inbound_present", "explicit_local_handler_api", "static_config_compatible")):
            report["reconciliation"] = reconcile(args.database, NativePreview(config), apply=False)
        print(json.dumps(report, sort_keys=True))
        return 0 if "reconciliation" in report else 3
    except Exception as error:
        print("NATIVE_PREVIEW_FAILED: " + type(error).__name__, file=sys.stderr)
        return 1

class PreviewTests(unittest.TestCase):
    def config(self):
        return {"inbounds": [{"tag": TAG, "port": 443, "protocol": "vless",
                 "settings": {"clients": [{"flow": "xtls-rprx-vision"}]},
                 "streamSettings": {"security": "reality"}}],
                "api": {"listen": ADDRESS, "services": ["HandlerService"]}}

    def test_readiness(self):
        r = readiness(self.config())
        self.assertTrue(r["managed_inbound_present"])
        self.assertTrue(r["static_config_compatible"])
        self.assertTrue(r["explicit_local_handler_api"])
        self.assertFalse(r["production_ready"])

    def test_untagged_test_inbound(self):
        config = self.config()
        del config["inbounds"][0]["tag"]
        self.assertFalse(readiness(config)["static_config_compatible"])

    def test_no_external_api(self):
        config = self.config()
        config["api"]["listen"] = "0.0.0.0:10085"
        runner = Mock()
        with self.assertRaises(SyncError):
            NativePreview(config, runner).users()
        runner.assert_not_called()

    def test_read_only_query(self):
        runner = Mock(return_value=Mock(returncode=0, stdout='{"users": []}'))
        native = NativePreview(self.config(), runner)
        self.assertEqual(native.users(), set())
        self.assertEqual(runner.call_args.args[0],
                         [BINARY, "api", "inbounduser", "--server=" + ADDRESS, "-tag=" + TAG])

    def test_mutations_denied(self):
        runner = Mock()
        native = NativePreview(self.config(), runner)
        with self.assertRaises(SyncError):
            native.api("adu", ["stdin:"], "{}")
        with self.assertRaises(SyncError):
            native.api("rmu", ["-tag=" + TAG, "example"])
        runner.assert_not_called()

    def test_preview_never_applies(self):
        with patch(__name__ + ".CONFIG", Mock(read_text=lambda: json.dumps(self.config()))), \
             patch(__name__ + ".reconcile", return_value={"mode": "preview"}) as rec:
            self.assertEqual(main(["--database", "/test/ledger.sqlite3"]), 0)
            self.assertFalse(rec.call_args.kwargs["apply"])

if __name__ == "__main__":
    sys.exit(main())
