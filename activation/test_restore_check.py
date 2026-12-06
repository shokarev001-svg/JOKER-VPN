import contextlib
import sqlite3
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

    def test_missing_file_not_created(self):
        missing = self.path.parent / "missing.sqlite3"
        with self.assertRaises(OSError):
            verify_backup(missing)
        self.assertFalse(missing.exists())


if __name__ == "__main__":
    unittest.main()
