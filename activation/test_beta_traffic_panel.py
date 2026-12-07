from pathlib import Path
import json
import tempfile
import unittest

from beta_traffic import snapshot
from beta_traffic_file import publish, read_snapshot
from beta_member_status import render_beta_members
from test_beta_traffic import FakeStats
from control_vouchers import issue_beta
from server import Ledger


class TrafficPanelTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = self.root / "ledger.db"
        self.path = self.root / "traffic.json"
        self.now = 1800000000
        self.ledger = Ledger(self.db, clock=lambda: self.now)
        self.token = "a"*64
        self.key = issue_beta(self.db, "1"*32, 30, clock=lambda: self.now)
        self.ledger.status(self.token, self.key)

    def report(self):
        return snapshot(self.db, FakeStats(), lambda: self.now, include_binding=True)

    def test_roundtrip_and_panel_no_identifiers(self):
        report = self.report()
        publish(self.path, report)
        self.assertEqual(read_snapshot(self.path, self.db, self.now)["counters"], {1: (123,456)})
        html = render_beta_members(self.db, self.now, self.path)
        self.assertIn("Принято:", html)
        self.assertNotIn(report["binding"], html)
        self.assertNotIn(self.key, html)
        self.assertNotIn(self.token, html)

    def test_stale_future_missing_and_symlink(self):
        publish(self.path, self.report())
        for at in (self.now-1, self.now+181):
            self.assertIsNone(read_snapshot(self.path, self.db, at))
        link = self.root / "link"
        link.symlink_to(self.path)
        self.assertIsNone(read_snapshot(link, self.db, self.now))
        self.assertIsNone(read_snapshot(self.root / "absent", self.db, self.now))

    def test_permissions_and_malformed(self):
        publish(self.path, self.report())
        self.path.chmod(0o644)
        self.assertIsNone(read_snapshot(self.path, self.db, self.now))
        report = self.report()
        report["rows"][0]["uplink_bytes"] = True
        publish(self.path, report)
        self.assertIsNone(read_snapshot(self.path, self.db, self.now))
        self.path.write_bytes(b"x"*8193)
        self.assertIsNone(read_snapshot(self.path, self.db, self.now))

    def test_rotation_invalidates_prior_counters(self):
        publish(self.path, self.report())
        self.assertTrue(self.ledger.rotate_profile(Ledger.digest(self.token)))
        self.assertIsNone(read_snapshot(self.path, self.db, self.now))
        self.assertIn("нет свежих данных", render_beta_members(self.db, self.now, self.path))

    def test_unavailable_never_shows_zero(self):
        xray = FakeStats()
        xray.failure = True
        publish(self.path, snapshot(self.db, xray, lambda: self.now, include_binding=True))
        self.assertEqual(read_snapshot(self.path, self.db, self.now)["counters"], {})
        self.assertNotIn("Принято:", render_beta_members(self.db, self.now, self.path))


if __name__ == "__main__":
    unittest.main()
