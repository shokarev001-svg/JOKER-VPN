from pathlib import Path
import tempfile
import unittest
import uuid

from server import Ledger, DAY, Rejected
from vpn_sync import desired_users


class ProfileRotationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "ledger.sqlite3"
        self.now = 1800000000
        self.endpoint = dict(host="8.8.8.8", port=443, network="tcp", security="reality",
                             sni="example.com", public_key="A"*43, short_id="", flow="")
        self.ledger = Ledger(self.path, clock=lambda: self.now, endpoint=self.endpoint)
        self.token = "a"*64
        self.owner = Ledger.digest(self.token)
        self.key = self.ledger.issue(7)
        self.ledger.status(self.token,self.key)

    def test_rotation_preserves_subscription_and_excludes_old_profile(self):
        first = self.ledger.status(self.token,include_profile=True)
        old = first["vpn"]["id"]
        self.assertTrue(self.ledger.rotate_profile(self.owner))
        new = self.ledger.status(self.token,include_profile=True)
        self.assertEqual(new["expires_at"],first["expires_at"])
        self.assertNotEqual(new["vpn"]["id"],old)
        self.assertEqual(uuid.UUID(new["vpn"]["id"]).version,4)
        desired = desired_users(self.path,self.now)
        self.assertNotIn(old,desired.values())
        self.assertIn(new["vpn"]["id"],desired.values())
        self.assertEqual(self.ledger.status(self.token,self.key)["remaining_days"],7)
        self.assertEqual(self.ledger.status(self.token,include_profile=True)["vpn"]["id"],new["vpn"]["id"])

    def test_rotation_does_not_change_other_account(self):
        other = "b"*64
        self.ledger.status(other,self.ledger.issue(1))
        before = self.ledger.status(other,include_profile=True)
        self.assertTrue(self.ledger.rotate_profile(self.owner))
        self.assertEqual(self.ledger.status(other,include_profile=True),before)

    def test_reject_unknown_expired_or_malformed_owner(self):
        self.assertFalse(self.ledger.rotate_profile("0"*64))
        with self.assertRaises(ValueError):
            self.ledger.rotate_profile("invalid")
        self.now += 7*DAY
        self.assertFalse(self.ledger.rotate_profile(self.owner))
        self.assertIsNone(self.ledger.status(self.token,include_profile=True)["vpn"])
        self.assertEqual(desired_users(self.path,self.now),{})

    def test_redeemed_key_cannot_be_transferred_after_rotation(self):
        self.assertTrue(self.ledger.rotate_profile(self.owner))
        with self.assertRaises(Rejected):
            self.ledger.status("c"*64,self.key)
