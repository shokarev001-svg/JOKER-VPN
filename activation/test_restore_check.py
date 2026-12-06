import contextlib
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from restore_check import verify_backup
from server import Ledger


class RestoreDrillTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "backup.sqlite3"
        Ledger(self.path)
        self.path.chmod(0o600)

    def test_valid_backup_is_unchanged(self):
        original = self.path.read_bytes()
        verify_backup(self.path)
        self.assertEqual(self.path.read_bytes(), original)

    def test_unprotected_backup_rejected(self):
        self.path.chmod(0o644)
        with self.assertRaises(ValueError):
            verify_backup(self.path)

    def test_corrupt_backup_rejected(self):
        self.path.write_bytes(b"invalid")
        with self.assertRaises((ValueError, sqlite3.Error)):
            verify_backup(self.path)

    def test_missing_schema_rejected(self):
        with contextlib.closing(sqlite3.connect(self.path)) as db:
            db.execute("DROP TABLE vouchers")
            db.commit()
        with self.assertRaises(ValueError):
            verify_backup(self.path)

    def test_missing_credential_rejected(self):
        with contextlib.closing(sqlite3.connect(self.path)) as db:
            db.execute("INSERT INTO members VALUES (?, ?)", ("test", 9999999999))
            db.commit()
        with self.assertRaises(ValueError):
            verify_backup(self.path)

    def test_unusable_credential_fails_and_corrected_backup_passes(self):
        owner = "a" * 64
        script = Path(__file__).with_name("restore_check.py")
        with contextlib.closing(sqlite3.connect(self.path)) as db:
            db.execute("INSERT INTO members VALUES (?, ?)", (owner, 9999999999))
            db.execute("INSERT INTO vpn_credentials VALUES (?, ?)", (owner, "invalid-test-uuid"))
            db.commit()
            before = self.path.read_bytes()
            result = subprocess.run([sys.executable, script, self.path], capture_output=True, text=True, timeout=10)
            self.assertEqual((result.returncode, result.stdout.strip(), result.stderr), (1, "RESTORE_DRILL_FAILED", ""))
            self.assertEqual(before, self.path.read_bytes())
            db.execute("UPDATE vpn_credentials SET uuid = ?", ("fd78901e-fc9c-4c9d-a6f4-2a83a434590b",))
            db.commit()
        verify_backup(self.path)

    def test_valid_unused_and_redeemed_vouchers(self):
        ledger = Ledger(self.path, clock=lambda: 1700000000)
        ledger.issue(7)
        used = ledger.issue(7)
        ledger.status("b" * 64, used)
        before = self.path.read_bytes()
        verify_backup(self.path)
        self.assertEqual(self.path.read_bytes(), before)

    def test_logically_invalid_vouchers_rejected(self):
        cases = [
            ("bad-hash", 7, 1800000000, None, None),
            ("a" * 64, 0, 1800000000, None, None),
            ("a" * 64, 366, 1800000000, None, None),
            ("a" * 64, 7, -1, None, None),
            ("a" * 64, 7, 1800000000, None, 1700000000),
            ("a" * 64, 7, 1800000000, "b" * 64, None),
            ("a" * 64, 7, 1800000000, "b" * 64, 1700000000),
        ]
        for row in cases:
            with self.subTest(case=cases.index(row)):
                with contextlib.closing(sqlite3.connect(self.path)) as db:
                    db.execute("DELETE FROM vouchers")
                    db.execute("INSERT INTO vouchers VALUES (?, ?, ?, ?, ?)", row)
                    db.commit()
                before = self.path.read_bytes()
                with self.assertRaisesRegex(ValueError, "unusable voucher records"):
                    verify_backup(self.path)
                self.assertEqual(self.path.read_bytes(), before)

    def test_redeemed_at_deadline_rejected(self):
        ledger = Ledger(self.path, clock=lambda: 1700000000)
        ledger.status("b" * 64, ledger.issue(7))
        with contextlib.closing(sqlite3.connect(self.path)) as db:
            db.execute("UPDATE vouchers SET redeemed = redeem_before")
            db.commit()
        with self.assertRaisesRegex(ValueError, "unusable voucher records"):
            verify_backup(self.path)

    def test_missing_file_not_created(self):
        missing = self.path.parent / "missing.sqlite3"
        with self.assertRaises(OSError):
            verify_backup(missing)
        self.assertFalse(missing.exists())


if __name__ == "__main__":
    unittest.main()
