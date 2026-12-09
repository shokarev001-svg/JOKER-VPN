import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from backup_integrity import verify_encrypted_artifact

class BackupIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.file = self.root / "encrypted-fixture"
        self.data = b"synthetic ciphertext fixture"
        self.file.write_bytes(self.data)
        self.digest = hashlib.sha256(self.data).hexdigest()

    def test_valid(self):
        self.assertTrue(verify_encrypted_artifact(self.file, self.digest))
        self.assertTrue(verify_encrypted_artifact(self.file, self.digest.upper()))

    def test_tampering(self):
        self.file.write_bytes(b"changed")
        self.assertFalse(verify_encrypted_artifact(self.file, self.digest))

    def test_invalid_digest(self):
        for value in (None, "", "g"*64, "0"*63):
            with self.assertRaises(ValueError):
                verify_encrypted_artifact(self.file, value)

    def test_size_bound(self):
        with self.assertRaises(ValueError):
            verify_encrypted_artifact(self.file, self.digest, 1)
        self.assertTrue(verify_encrypted_artifact(self.file, self.digest, len(self.data)))

    def test_empty(self):
        self.file.write_bytes(b"")
        with self.assertRaises(ValueError):
            verify_encrypted_artifact(self.file, hashlib.sha256(b"").hexdigest())

    def test_symlink(self):
        link = self.root / "link"
        link.symlink_to(self.file)
        with self.assertRaises(OSError):
            verify_encrypted_artifact(link, self.digest)

    def test_fifo(self):
        fifo = self.root / "fifo"
        os.mkfifo(fifo)
        with self.assertRaises(ValueError):
            verify_encrypted_artifact(fifo, self.digest)

    def test_directory(self):
        with self.assertRaises(ValueError):
            verify_encrypted_artifact(self.root, self.digest)

    def test_missing(self):
        with self.assertRaises(FileNotFoundError):
            verify_encrypted_artifact(self.root / "missing", self.digest)

    def test_invalid_limit(self):
        for value in (0, -1, True, 17*1024**3):
            with self.assertRaises(ValueError):
                verify_encrypted_artifact(self.file, self.digest, value)

if __name__ == "__main__":
    unittest.main(verbosity=2)
