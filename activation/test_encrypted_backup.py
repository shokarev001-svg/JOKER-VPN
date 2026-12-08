from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from server import Ledger
from encrypted_backup import create_bundle, verify_bundle


@unittest.skipUnless(shutil.which("age") and shutil.which("age-keygen"),"age required")
class EncryptedBackupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = self.root/"ledger.sqlite3"
        ledger = Ledger(self.db,clock=lambda:1800000000)
        self.db.chmod(0o600)
        ledger.status("a"*64,ledger.issue(7))
        self.identity = self.root/"identity.txt"
        self.recipient = self.generate_identity(self.identity)
        self.key = b"x"*32
        self.bundle = self.root/"backup.age"

    def generate_identity(self,path):
        subprocess.run(["age-keygen","-o",str(path)],check=True,capture_output=True)
        path.chmod(0o600)
        return subprocess.check_output(["age-keygen","-y",str(path)],text=True).strip()

    def create(self):
        create_bundle(self.db,self.bundle,self.recipient,self.key,1)

    def test_roundtrip_encrypted_and_source_unchanged(self):
        before = self.db.read_bytes()
        self.create()
        self.assertNotIn(b"SQLite format 3",self.bundle.read_bytes())
        self.assertEqual(self.bundle.stat().st_mode & 0o777,0o600)
        verify_bundle(self.bundle,self.identity,self.key,1)
        self.assertEqual(self.db.read_bytes(),before)

    def test_wrong_identity_and_tampering(self):
        self.create()
        wrong = self.root/"wrong.txt"
        self.generate_identity(wrong)
        with self.assertRaises(subprocess.CalledProcessError):
            verify_bundle(self.bundle,wrong,self.key,1)
        data = bytearray(self.bundle.read_bytes())
        data[-1] ^= 1
        self.bundle.write_bytes(data)
        with self.assertRaises(subprocess.CalledProcessError):
            verify_bundle(self.bundle,self.identity,self.key,1)

    def test_wrong_checkpoint_and_replay_rejected(self):
        self.create()
        with self.assertRaises(ValueError):
            verify_bundle(self.bundle,self.identity,b"y"*32,1)
        with self.assertRaises(ValueError):
            verify_bundle(self.bundle,self.identity,self.key,2)

    def test_no_overwrite_and_invalid_recipient(self):
        self.create()
        before = self.bundle.read_bytes()
        with self.assertRaises(FileExistsError):
            self.create()
        self.assertEqual(self.bundle.read_bytes(),before)
        with self.assertRaises(ValueError):
            create_bundle(self.db,self.root/"other.age","invalid",self.key,1)
