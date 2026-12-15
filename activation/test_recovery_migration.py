from pathlib import Path
import tempfile
import unittest

from server import DAY, Ledger, Rejected
from shield_monitor import backup
from restore_check import verify_backup
from vpn_sync import desired_users


class RecoveryMigrationTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root / "staging.sqlite3"
        self.now = 1800000000
        self.endpoint = dict(host="8.8.8.8", port=443, network="tcp",
                             security="reality", sni="example.com",
                             public_key="A"*43, short_id="", flow="")
        self.old, self.new, self.third = "a"*64, "b"*64, "c"*64
        self.ledger = Ledger(self.path, clock=lambda: self.now, endpoint=self.endpoint)
        self.path.chmod(0o600)
        self.voucher = self.ledger.issue(7)
        self.ledger.status(self.old, self.voucher)
        # Reconstruct the prior schema on the disposable database only.
        with self.ledger.connect() as db:
            db.execute("DROP TABLE membership_recovery_codes")

    def reopen(self, enabled=False):
        return Ledger(self.path, clock=lambda: self.now, endpoint=self.endpoint,
                      self_recovery_enabled=enabled)

    def test_existing_membership_survives_additive_schema_migration(self):
        before = self.ledger.status(self.old, include_profile=True)
        previous = backup(self.path, self.root / "legacy")
        migrated = self.reopen()
        self.assertEqual(migrated.status(self.old, include_profile=True), before)
        self.assertEqual(migrated.status(self.old, self.voucher)["expires_at"], before["expires_at"])
        with self.assertRaises(Rejected):
            migrated.issue_recovery_code(self.old)
        verify_backup(previous)
        current = backup(self.path, self.root / "migrated")
        verify_backup(current)
        # Migration changes checkpoint state; a pre-migration snapshot
        # must not silently match the current trusted security state.
        with self.assertRaisesRegex(ValueError, "security state differs"):
            verify_backup(previous, current)

    def test_recover_twice_with_fresh_codes_and_preserve_profile_ownership(self):
        before = self.ledger.status(self.old, include_profile=True)
        self.now += DAY
        migrated = self.reopen(True)
        first = migrated.issue_recovery_code(self.old)["recovery_code"]
        migrated.recover_membership(self.new, first)
        reopened = self.reopen(True)
        after = reopened.status(self.new, include_profile=True)
        self.assertEqual(after["expires_at"], before["expires_at"])
        self.assertEqual(after["remaining_days"], 6)
        self.assertNotEqual(after["vpn"]["id"], before["vpn"]["id"])
        self.assertEqual(set(desired_users(self.path, self.now).values()), {after["vpn"]["id"]})
        with self.assertRaises(Rejected):
            reopened.status(self.old, include_profile=True)
        with self.assertRaises(Rejected):
            reopened.recover_membership(self.third, first)

        second = reopened.issue_recovery_code(self.new)["recovery_code"]
        reopened.recover_membership(self.third, second)
        final = self.reopen(True).status(self.third, include_profile=True)
        self.assertEqual(final["expires_at"], before["expires_at"])
        self.assertEqual(final["remaining_days"], 6)
        self.assertNotEqual(final["vpn"]["id"], after["vpn"]["id"])
        self.assertEqual(set(desired_users(self.path, self.now).values()), {final["vpn"]["id"]})
        with self.assertRaises(Rejected):
            reopened.status(self.new, include_profile=True)
        verify_backup(backup(self.path, self.root / "final"))
