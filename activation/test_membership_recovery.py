from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import tempfile
import unittest

from server import Ledger, Rejected, DAY
from vpn_sync import desired_users


class MembershipRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "ledger.sqlite3"
        self.now = 1800000000
        self.endpoint = dict(host="8.8.8.8", port=443, network="tcp", security="reality",
                             sni="example.com", public_key="A"*43, short_id="", flow="")
        self.ledger = Ledger(self.path, clock=lambda:self.now, endpoint=self.endpoint)
        self.old, self.new, self.other = "a"*64, "b"*64, "c"*64
        self.key = self.ledger.issue(7)
        self.ledger.status(self.old,self.key)

    def transfer(self, old, new):
        return self.ledger.transfer_membership(Ledger.digest(old),Ledger.digest(new))

    def test_preserves_time_and_replaces_profile(self):
        before = self.ledger.status(self.old, include_profile=True)
        self.now += DAY
        self.assertTrue(self.transfer(self.old,self.new))
        after = self.ledger.status(self.new, include_profile=True)
        self.assertEqual(after["expires_at"],before["expires_at"])
        self.assertEqual(after["remaining_days"],6)
        self.assertNotEqual(after["vpn"]["id"],before["vpn"]["id"])
        self.assertNotIn(before["vpn"]["id"],desired_users(self.path,self.now).values())
        self.assertIn(after["vpn"]["id"],desired_users(self.path,self.now).values())
        self.assertEqual(self.ledger.status(self.new,self.key)["remaining_days"],6)
        self.assertNotIn(self.new.encode(),self.path.read_bytes())

    def test_revoked_token_cannot_redeem_or_request_profile(self):
        self.assertTrue(self.transfer(self.old,self.new))
        for key in (None,self.key,self.ledger.issue(7)):
            with self.assertRaisesRegex(Rejected,"revoked_token"):
                self.ledger.status(self.old,key,include_profile=True)
        self.assertFalse(self.transfer(self.new,self.old))

    def test_reject_existing_target_and_expired_account(self):
        self.ledger.status(self.other,self.ledger.issue(1))
        self.assertFalse(self.transfer(self.old,self.other))
        self.assertEqual(self.ledger.status(self.old)["remaining_days"],7)
        self.now += 7*DAY
        self.assertFalse(self.transfer(self.old,self.new))

    def test_concurrent_transfers_have_one_winner(self):
        with ThreadPoolExecutor(max_workers=2) as pool:
            result = list(pool.map(lambda token:self.transfer(self.old,token), [self.new,self.other]))
        self.assertEqual(sum(result),1)
        self.assertEqual(len(desired_users(self.path,self.now)),1)

    def test_missing_revocation_schema_fails_closed(self):
        # A pre-migration DB must be upgraded by the new service before admin transfer.
        with self.ledger.connect() as db:
            db.execute("DROP TABLE revoked_tokens")
        import sqlite3
        with self.assertRaises(sqlite3.Error):
            self.transfer(self.old,self.new)
        with self.ledger.connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM members").fetchone()[0],1)
