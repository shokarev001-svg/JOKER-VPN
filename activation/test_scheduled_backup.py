from pathlib import Path
import tempfile
import unittest

from scheduled_backup import run_backup, MAX_LOCAL, MIN_FREE


class ScheduledBackupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.counter = self.root/"sequence"
        self.key = self.root/"checkpoint.key"
        self.recipient = self.root/"recipient.txt"
        for path,data in ((self.counter,b"0\n"),(self.key,b"x"*32),(self.recipient,b"test-recipient\n")):
            path.write_bytes(data)
            path.chmod(0o600)

    def fake_create(self,database,destination,recipient,key,sequence):
        destination.write_bytes(b"synthetic ciphertext")
        destination.chmod(0o600)

    def run_job(self,create=None,free=MIN_FREE):
        return run_backup(self.root/"ledger.sqlite3",self.root,self.recipient,self.key,
                          create=create or self.fake_create,free=free)

    def test_increments_without_overwrite(self):
        self.assertEqual(self.run_job(),1)
        self.assertEqual(self.run_job(),2)
        self.assertEqual(len(list(self.root.glob("*.age"))),2)
        self.assertEqual(self.counter.read_text(),"2\n")

    def test_failure_burns_sequence(self):
        def fail(*args):
            raise OSError("fixture failure")
        with self.assertRaises(OSError):
            self.run_job(fail)
        self.assertEqual(self.run_job(),2)

    def test_missing_counter_and_low_space(self):
        with self.assertRaises(ValueError):
            self.run_job(free=0)
        self.assertEqual(self.counter.read_text(),"0\n")
        self.counter.unlink()
        with self.assertRaises(OSError):
            self.run_job()

    def test_capacity_never_prunes(self):
        for i in range(MAX_LOCAL):
            self.run_job()
        with self.assertRaises(ValueError):
            self.run_job()
        self.assertEqual(len(list(self.root.glob("*.age"))),MAX_LOCAL)

    def test_counter_rollback_rejected(self):
        self.run_job()
        self.counter.write_text("0\n")
        with self.assertRaises(ValueError):
            self.run_job()
