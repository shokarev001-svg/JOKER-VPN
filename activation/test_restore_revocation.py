from pathlib import Path
import tempfile
import unittest
import sqlite3

from server import Ledger
from restore_check import verify_backup
from shield_monitor import backup


class RestoreRevocationGuardTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root / "current.sqlite3"
        self.now = 1800000000
        self.ledger = Ledger(self.path, clock=lambda:self.now)
        self.path.chmod(0o600)
        self.old = "a"*64
        self.new = "b"*64
        self.ledger.status(self.old, self.ledger.issue(7))
        self.older = backup(self.path,self.root/"old")

    def snapshot(self):
        return backup(self.path,self.root/"reference")

    def test_pre_transfer_backup_fails_against_current_snapshot(self):
        self.assertTrue(self.ledger.transfer_membership(Ledger.digest(self.old),Ledger.digest(self.new)))
        current = self.snapshot()
        original = self.older.read_bytes()
        verify_backup(self.older)
        with self.assertRaisesRegex(ValueError,"security state differs"):
            verify_backup(self.older,current)
        self.assertEqual(self.older.read_bytes(),original)

    def test_rotation_and_redemption_rollback_detected(self):
        self.assertTrue(self.ledger.rotate_profile(Ledger.digest(self.old)))
        with self.assertRaisesRegex(ValueError,"security state differs"):
            verify_backup(self.older,self.snapshot())
        before = self.snapshot()
        self.ledger.status(self.old,self.ledger.issue(1))
        with self.assertRaisesRegex(ValueError,"security state differs"):
            verify_backup(before,self.snapshot())

    def test_matching_independent_snapshot_passes(self):
        self.assertTrue(self.ledger.transfer_membership(Ledger.digest(self.old),Ledger.digest(self.new)))
        current = self.snapshot()
        other = backup(self.path,self.root/"other")
        verify_backup(other,current)
        with self.assertRaisesRegex(ValueError,"independent"):
            verify_backup(current,current)

    def test_revoked_member_is_rejected_even_without_reference(self):
        with self.ledger.connect() as db:
            db.execute("INSERT INTO revoked_tokens VALUES (?,?)",(Ledger.digest(self.old),self.now))
        with self.assertRaisesRegex(ValueError,"revoked member"):
            verify_backup(self.snapshot())

    def test_missing_schema_or_reference_fails_closed(self):
        with self.ledger.connect() as db:
            db.execute("DROP TABLE revoked_tokens")
        legacy = self.snapshot()
        verify_backup(legacy)
        with self.assertRaisesRegex(ValueError,"revocation schema missing"):
            verify_backup(legacy,self.older)
        with self.assertRaises(OSError):
            verify_backup(self.older,self.root/"missing.sqlite3")
