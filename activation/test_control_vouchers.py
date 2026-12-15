from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from control_vouchers import issue_beta, beta_count, BetaLimit, DuplicateRequest
from server import Ledger, Rejected
from admin_audit import read_actions


class BetaVoucherTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "ledger.sqlite3"
        self.now = 1800000000
        self.ledger = Ledger(self.path, clock=lambda: self.now)

    def issue(self, n, days=7):
        return issue_beta(self.path, f"{n:032x}", days, clock=lambda: self.now)

    def test_thirty_day_invitation_and_count(self):
        self.assertEqual(beta_count(self.path), 0)
        key = self.issue(1, days=30)
        self.assertEqual(beta_count(self.path), 1)
        self.assertEqual(self.ledger.status("a" * 64, key)["remaining_days"], 30)
        self.assertEqual(self.ledger.status("a" * 64, key)["remaining_days"], 30)
        self.assertEqual(beta_count(self.path), 1)
        for i in range(2, 6):
            self.issue(i, days=30)
        self.assertEqual(beta_count(self.path), 5)
        with self.assertRaises(BetaLimit):
            self.issue(6, days=30)

    def test_existing_redemption_contract(self):
        key = self.issue(1)
        self.assertRegex(key, r"^JOKER-[0-9A-F]{48}$")
        state = self.ledger.status("a" * 64, key)
        self.assertEqual(state["remaining_days"], 7)
        self.assertEqual(self.ledger.status("a" * 64, key)["remaining_days"], 7)
        self.assertNotIn(key.encode(), self.path.read_bytes())

    def test_duplicate_and_five_key_cap(self):
        for i in range(5):
            self.issue(i)
        with self.assertRaises(DuplicateRequest):
            self.issue(0)
        with self.assertRaises(BetaLimit):
            self.issue(5)
        with self.ledger.connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM vouchers").fetchone()[0], 5)

    def test_invalid_input_and_missing_database(self):
        for days in (0, 31, 90, 365, True):
            with self.assertRaises(ValueError):
                self.issue(1, days)
        missing = self.path.with_name("missing.sqlite3")
        with self.assertRaises(sqlite3.Error):
            issue_beta(missing, "a" * 32, 7)
        self.assertFalse(missing.exists())

    def test_concurrent_same_request_only_one_key(self):
        def run(_):
            try:
                self.issue(1)
                return "created"
            except DuplicateRequest:
                return "duplicate"
        with ThreadPoolExecutor(max_workers=4) as pool:
            outcomes = list(pool.map(run, range(4)))
        self.assertEqual(outcomes.count("created"), 1)
        self.assertEqual(outcomes.count("duplicate"), 3)

    def test_concurrent_distinct_requests_never_exceed_five(self):
        def run(n):
            try:
                return self.issue(n)
            except BetaLimit:
                return None
        with ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = list(pool.map(run, range(10)))
        keys = [key for key in outcomes if key is not None]
        self.assertEqual(len(keys), 5)
        self.assertEqual(len(set(keys)), 5)
        with self.ledger.connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM beta_issuance").fetchone()[0], 5)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM vouchers").fetchone()[0], 5)
        self.assertEqual(len(read_actions(self.path)), 5)

    def test_five_independent_members_and_no_cross_redemption(self):
        keys = [self.issue(n, days=1 if n == 0 else 7) for n in range(5)]
        tokens = [f"{n+1:064x}" for n in range(5)]
        for n, (token, key) in enumerate(zip(tokens, keys)):
            days = 1 if n == 0 else 7
            self.assertEqual(self.ledger.status(token, key)["remaining_days"], days)
            self.assertEqual(self.ledger.status(token, key)["remaining_days"], days)
        for n, token in enumerate(tokens):
            with self.assertRaisesRegex(Rejected, "^used_key$"):
                self.ledger.status(token, keys[(n+1) % 5])
            self.assertEqual(self.ledger.status(token)["remaining_days"], 1 if n == 0 else 7)
        with self.ledger.connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(DISTINCT uuid) FROM vpn_credentials").fetchone()[0], 5)

    def test_unredeemed_beta_key_expires_at_deadline(self):
        key = self.issue(1)
        self.now += 7 * 86400
        with self.assertRaisesRegex(Rejected, "^expired_key$"):
            self.ledger.status("a" * 64, key)
        self.assertEqual(self.ledger.status("a" * 64)["status"], "inactive")

    def test_audit_failure_rolls_back_issuance(self):
        self.issue(1)
        with patch("control_vouchers.record_action", side_effect=sqlite3.OperationalError("synthetic audit failure")):
            with self.assertRaises(sqlite3.OperationalError):
                self.issue(2)
        with self.ledger.connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM vouchers").fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM beta_issuance").fetchone()[0], 1)
        self.issue(2)
        self.assertEqual(len(read_actions(self.path)), 2)
