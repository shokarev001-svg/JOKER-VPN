from pathlib import Path
import tempfile
import unittest

from server import Ledger
from security_checkpoint import make_checkpoint, verify_checkpoint, write_new, read_private


class SecurityCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.path = self.root / "ledger.sqlite3"
        self.ledger = Ledger(self.path, clock=lambda:1800000000)
        self.path.chmod(0o600)
        self.token = "a"*64
        self.ledger.status(self.token,self.ledger.issue(7))
        self.key = b"x"*32

    def test_valid_and_modified_state(self):
        checkpoint = make_checkpoint(self.path,self.key,1)
        verify_checkpoint(self.path,self.key,checkpoint,1)
        self.ledger.rotate_profile(Ledger.digest(self.token))
        with self.assertRaises(ValueError):
            verify_checkpoint(self.path,self.key,checkpoint,1)

    def test_wrong_key_and_tampered_checkpoint(self):
        checkpoint = make_checkpoint(self.path,self.key,2)
        with self.assertRaises(ValueError):
            verify_checkpoint(self.path,b"y"*32,checkpoint,2)
        with self.assertRaises(ValueError):
            verify_checkpoint(self.path,self.key,{**checkpoint,"mac":"0"*64},2)

    def test_old_valid_checkpoint_rejected_by_external_sequence(self):
        checkpoint = make_checkpoint(self.path,self.key,1)
        with self.assertRaisesRegex(ValueError,"sequence mismatch"):
            verify_checkpoint(self.path,self.key,checkpoint,2)

    def test_exclusive_private_file(self):
        path = self.root / "checkpoint.json"
        checkpoint = make_checkpoint(self.path,self.key,1)
        write_new(path,checkpoint)
        original = read_private(path,4096)
        with self.assertRaises(FileExistsError):
            write_new(path,checkpoint)
        self.assertEqual(read_private(path,4096),original)
        path.chmod(0o644)
        with self.assertRaises(ValueError):
            read_private(path,4096)

    def test_invalid_key_and_sequence(self):
        with self.assertRaises(ValueError):
            make_checkpoint(self.path,b"short",1)
        with self.assertRaises(ValueError):
            make_checkpoint(self.path,self.key,0)
