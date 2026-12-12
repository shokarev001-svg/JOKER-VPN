import hashlib
import tempfile
import unittest
from pathlib import Path

from device_evidence_bootstrap import bootstrap
from device_evidence_gate import REQUIRED, evaluate


class BootstrapTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.archive = Path(self.temp.name) / "fixture.zip"
        self.archive.write_bytes(b"synthetic test archive bytes")
        self.digest = hashlib.sha256(self.archive.read_bytes()).hexdigest()

    def make(self, digest=None, source="a" * 40, run=1, artifact=2):
        return bootstrap(self.archive, self.digest if digest is None else digest,
                         source, run, artifact)

    def test_initial_record_never_approves_release(self):
        report = self.make()
        self.assertEqual(len(report["cases"]), 34)
        self.assertEqual({c["id"] for c in report["cases"]}, REQUIRED)
        self.assertEqual({c["status"] for c in report["cases"]}, {"NOT_RUN"})
        state = evaluate(report)
        self.assertFalse(state["record_complete"])
        self.assertFalse(state["release_approved"])
        self.assertFalse(state["evidence_authenticated"])
        self.assertEqual(set(state["outstanding"]), REQUIRED)

    def test_changed_archive_rejected(self):
        self.archive.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            self.make()

    def test_invalid_digest_rejected(self):
        with self.assertRaises(ValueError):
            self.make("not-a-digest")

    def test_invalid_metadata_rejected(self):
        for fields in ({"source": "a"}, {"run": 0}, {"artifact": -1}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                self.make(**fields)

    def test_missing_archive_rejected(self):
        self.archive.unlink()
        with self.assertRaises(OSError):
            self.make()


if __name__ == "__main__":
    unittest.main()
