from pathlib import Path
import tempfile
import unittest

from server import Ledger
from beta_enroll import enroll
from beta_traffic import identities
from control_vouchers import beta_count


class BetaEnrollmentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "ledger.db"
        self.now = 1800000000
        self.ledger = Ledger(self.path, clock=lambda: self.now)

    def test_existing_active_key_preserved(self):
        key = self.ledger.issue(7, 7)
        token = "a"*64
        before = self.ledger.status(token, key)
        self.assertEqual(enroll(self.path, key, self.now), 1)
        self.assertEqual(enroll(self.path, key, self.now), 1)
        self.assertEqual(beta_count(self.path), 1)
        self.assertEqual(self.ledger.status(token), before)
        self.assertEqual(set(identities(self.path, self.now)), {1})
        self.assertNotIn(key.encode(), self.path.read_bytes())

    def test_pending_and_five_limit(self):
        for i in range(5):
            self.assertEqual(enroll(self.path, self.ledger.issue(7, 7), self.now), i+1)
        with self.assertRaises(ValueError):
            enroll(self.path, self.ledger.issue(7, 7), self.now)
        self.assertEqual(beta_count(self.path), 5)
        self.assertEqual(identities(self.path, self.now), {})

    def test_wrong_duration_expired_and_missing(self):
        for key in ("bad", self.ledger.issue(30, 7)):
            with self.assertRaises(ValueError):
                enroll(self.path, key, self.now)
        key = self.ledger.issue(7, 1)
        with self.assertRaises(ValueError):
            enroll(self.path, key, self.now+86400)
        with self.assertRaises(Exception):
            enroll(self.path.with_name("missing.db"), key, self.now)
        self.assertFalse(self.path.with_name("missing.db").exists())
