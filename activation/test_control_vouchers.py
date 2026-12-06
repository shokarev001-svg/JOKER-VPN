from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3
import tempfile
import unittest

from control_vouchers import issue_beta, BetaLimit, DuplicateRequest
from server import Ledger


class BetaVoucherTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "ledger.sqlite3"
        self.now = 1800000000
        self.ledger = Ledger(self.path, clock=lambda: self.now)

    def issue(self, n, days=7):
        return issue_beta(self.path, f"{n:032x}", days, clock=lambda: self.now)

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
        for days in (0, 30, True):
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
