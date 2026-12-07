from pathlib import Path
import tempfile
import unittest

from beta_member_status import beta_members, render_beta_members
from control_vouchers import issue_beta
from server import Ledger


class BetaMemberStatusTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "ledger.sqlite3"
        self.now = 1800000000
        self.ledger = Ledger(self.path, clock=lambda: self.now)

    def issue(self, n):
        return issue_beta(self.path, f"{n:032x}", 30, clock=lambda: self.now)

    def test_empty_and_missing(self):
        self.assertEqual([r["state"] for r in beta_members(self.path, self.now)], ["UNISSUED"] * 5)
        missing = self.path.with_name("missing.sqlite")
        self.assertIsNone(beta_members(missing, self.now))
        self.assertFalse(missing.exists())

    def test_five_slots_and_expiry(self):
        keys = [self.issue(n) for n in range(5)]
        tokens = [f"{n+1:064x}" for n in range(5)]
        for token, key in zip(tokens[:3], keys[:3]):
            self.ledger.status(token, key)
        before = self.path.read_bytes()
        rows = beta_members(self.path, self.now)
        self.assertEqual([r["state"] for r in rows], ["ACTIVE"]*3+["INVITED"]*2)
        self.assertEqual(rows[0]["remaining_days"], 30)
        html = render_beta_members(self.path, self.now)
        for key in keys + tokens:
            self.assertNotIn(key, html)
        self.assertEqual(before, self.path.read_bytes())
        later = beta_members(self.path, self.now + 31*86400)
        self.assertEqual([r["state"] for r in later], ["EXPIRED"]*3+["INVITATION_EXPIRED"]*2)

    def test_duplicate_owner_is_not_two_members(self):
        token = "b"*64
        self.ledger.status(token, self.issue(1))
        self.ledger.status(token, self.issue(2))
        rows = beta_members(self.path, self.now)
        self.assertTrue(rows[0]["duplicate_owner"])
        self.assertTrue(rows[1]["duplicate_owner"])
        self.assertFalse(rows[2]["duplicate_owner"])

    def test_missing_voucher_is_unknown(self):
        self.issue(1)
        with self.ledger.connect() as db:
            db.execute("DELETE FROM vouchers")
        self.assertEqual(beta_members(self.path, self.now)[0]["state"], "UNKNOWN")

    def test_revoked_owner(self):
        token = "a"*64
        self.ledger.status(token, self.issue(1))
        with self.ledger.connect() as db:
            db.execute("INSERT INTO revoked_tokens VALUES (?, ?)", (Ledger.digest(token), self.now))
        self.assertEqual(beta_members(self.path, self.now)[0]["state"], "REVOKED")


if __name__ == "__main__":
    unittest.main()
