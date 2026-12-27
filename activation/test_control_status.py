import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest

from control_status import CHECKS, ledger_summary, health_summary, render_status
from server import Ledger


class ControlStatusTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.now = 1800000000

    def test_ledger_counts_read_only_and_no_credentials(self):
        path = self.root / "ledger.sqlite3"
        ledger = Ledger(path, clock=lambda: self.now)
        token = "b" * 64
        key = ledger.issue(7)
        ledger.status(token, key)
        ledger.issue(1)
        before = path.read_bytes()
        self.assertEqual(ledger_summary(path, self.now),
                         {"total": 1, "active": 1, "expired": 0, "unused_keys": 1})
        self.assertEqual(ledger_summary(path, self.now + 8 * 86400)["expired"], 1)
        self.assertEqual(path.read_bytes(), before)
        self.assertNotIn(token, render_status(path, None))
        self.assertNotIn(key, render_status(path, None))

    def test_missing_ledger_is_not_created(self):
        path = self.root / "missing.sqlite3"
        self.assertIsNone(ledger_summary(path, self.now))
        self.assertFalse(path.exists())

    def health_file(self, age=0, checks=None):
        path = self.root / "health.json"
        if checks is None:
            checks = dict(activation_service=True, xray_container=True, sync_recent=True,
                          primary_local_tcp=True, primary_api_https=True, reserve_local_tcp=False,
                          private_token="secret")
        path.write_text(json.dumps({"status": "OK", "checks": checks}))
        path.chmod(0o600)
        os.utime(path, (self.now-age, self.now-age))
        return path

    def test_failed_check_cannot_be_green_and_only_allowlist_returned(self):
        path = self.health_file()
        result = health_summary(path, self.now)
        self.assertEqual(result["state"], "DEGRADED")
        self.assertFalse(result["checks"]["reserve_local_tcp"])
        self.assertNotIn("private_token", result["checks"])
        self.assertNotIn("secret", str(result))

    def test_stale_future_or_incomplete_health(self):
        for age in (241, -1):
            self.assertEqual(health_summary(self.health_file(age), self.now)["state"], "stale")
        self.assertIsNone(health_summary(self.health_file(checks={"activation_service": True}), self.now))

    def test_green_status_requires_complete_boolean_checks(self):
        healthy = dict.fromkeys(CHECKS, True)
        path = self.health_file(checks=healthy)
        self.assertEqual(health_summary(path, self.now)["state"], "OK")
        for key in ("sync_last_result", "sync_timer", "backup_recent_protected"):
            incomplete = {name: value for name, value in healthy.items() if name != key}
            with self.subTest(key=key):
                self.assertIsNone(health_summary(self.health_file(checks=incomplete), self.now))
                incomplete[key] = "success"
                self.assertIsNone(health_summary(self.health_file(checks=incomplete), self.now))
                incomplete[key] = False
                self.assertEqual(
                    health_summary(self.health_file(checks=incomplete), self.now)["state"], "DEGRADED"
                )

    def test_recent_copy_does_not_make_old_observations_fresh(self):
        path = self.health_file(checks=dict.fromkeys(CHECKS, True))
        report = json.loads(path.read_text())
        def store(endpoint_timestamp, started_timestamp):
            report["endpoint_reachability"] = {"checked_at_unix": endpoint_timestamp}
            report["observation_started_unix_ns"] = started_timestamp
            path.write_text(json.dumps(report))
            os.utime(path, (self.now, self.now))

        store(self.now - 241, (self.now - 241) * 1_000_000_000)
        self.assertEqual(health_summary(path, self.now)["state"], "stale")
        store(self.now, (self.now - 241) * 1_000_000_000)
        self.assertEqual(health_summary(path, self.now)["state"], "stale")
        store(self.now, (self.now - 30) * 1_000_000_000)
        self.assertEqual(health_summary(path, self.now)["age_seconds"], 30)
        store(self.now, (self.now + 1) * 1_000_000_000)
        self.assertIsNone(health_summary(path, self.now))
        store(self.now + 1, self.now * 1_000_000_000)
        self.assertEqual(health_summary(path, self.now)["state"], "stale")

    def test_unsafe_or_oversized_health_rejected(self):
        path = self.health_file()
        path.chmod(0o644)
        self.assertIsNone(health_summary(path, self.now))
        path.chmod(0o600)
        link = self.root / "link"
        link.symlink_to(path)
        self.assertIsNone(health_summary(link, self.now))
        path.write_bytes(b"x" * 16385)
        os.utime(path, (self.now, self.now))
        self.assertIsNone(health_summary(path, self.now))

    def test_no_data_rendered_as_unknown(self):
        html = render_status(None, None)
        self.assertIn("Нет доступных данных подписок", html)
        self.assertIn("Нет доступных данных мониторинга", html)
        self.assertNotIn("Локальные проверки пройдены", html)


if __name__ == "__main__":
    unittest.main()
