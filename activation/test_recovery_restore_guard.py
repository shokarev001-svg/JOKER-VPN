from pathlib import Path
import tempfile
import unittest

from server import Ledger, Rejected
from restore_check import verify_backup
from security_checkpoint import make_checkpoint, verify_checkpoint
from shield_monitor import backup


class RecoveryRestoreGuardTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root / "current.sqlite3"
        self.ledger = Ledger(self.path, clock=lambda: 1800000000, self_recovery_enabled=True)
        self.path.chmod(0o600)
        self.old, self.new = "a"*64, "b"*64
        self.ledger.status(self.old, self.ledger.issue(7))

    def test_replaced_code_changes_trusted_state(self):
        self.ledger.issue_recovery_code(self.old)
        old = backup(self.path, self.root / "old")
        checkpoint = make_checkpoint(old, b"x"*32, 1)
        self.ledger.issue_recovery_code(self.old)
        reference = backup(self.path, self.root / "reference")
        with self.assertRaisesRegex(ValueError, "security state differs"):
            verify_backup(old, reference)
        with self.assertRaises(ValueError):
            verify_checkpoint(reference, b"x"*32, checkpoint, 1)

    def test_matching_snapshots_pass(self):
        self.ledger.issue_recovery_code(self.old)
        first = backup(self.path, self.root / "first")
        second = backup(self.path, self.root / "second")
        verify_backup(first, second)

    def test_admin_transfer_removes_recovery_code(self):
        code = self.ledger.issue_recovery_code(self.old)["recovery_code"]
        self.assertTrue(self.ledger.transfer_membership(Ledger.digest(self.old), Ledger.digest(self.new)))
        with self.ledger.connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM membership_recovery_codes").fetchone()[0], 0)
        with self.assertRaises(Rejected):
            self.ledger.recover_membership("c"*64, code)
        verify_backup(backup(self.path, self.root / "after"))

    def test_orphan_recovery_code_is_rejected(self):
        with self.ledger.connect() as db:
            db.execute("INSERT INTO membership_recovery_codes VALUES (?,?)", ("d"*64, "e"*64))
        with self.assertRaisesRegex(ValueError, "recovery owner invalid"):
            verify_backup(backup(self.path, self.root / "bad"))
