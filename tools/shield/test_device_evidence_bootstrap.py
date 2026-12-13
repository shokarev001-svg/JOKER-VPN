import hashlib
import tempfile
import unittest
from pathlib import Path

from device_evidence_bootstrap import bootstrap, check_stable_test_update, STABLE_TEST_SIGNER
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



class StableUpdateTests(unittest.TestCase):
    def setUp(self):
        self.badging = ("package: name='com.joker.vpn.shieldtest.stable' "
                        "versionCode='4000755' versionName='2.3.15-shield-test'\n"
                        "native-code: 'arm64-v8a'\n")
        self.cert = ("Signer #1 certificate SHA-256 digest: " + STABLE_TEST_SIGNER
                     + "\nNumber of signers: 1\n")

    def test_compatible(self):
        self.assertEqual(check_stable_test_update(self.badging, self.cert)["version_code"], 4000755)

    def test_incompatible(self):
        cases = [
            (self.badging.replace(".stable", ".sessioncheck"), self.cert),
            (self.badging.replace("4000755", "4000754"), self.cert),
            (self.badging.replace("4000755", "4000753"), self.cert),
            (self.badging.replace("arm64-v8a", "x86_64"), self.cert),
            (self.badging, self.cert.replace(STABLE_TEST_SIGNER, "0" * 64)),
            (self.badging, self.cert.replace("signers: 1", "signers: 2")),
            (self.badging + self.badging, self.cert),
            (self.badging, self.cert + self.cert),
            (self.badging, ""),
        ]
        for badging, cert in cases:
            with self.subTest(badging=badging, cert=cert), self.assertRaises(ValueError):
                check_stable_test_update(badging, cert)


if __name__ == "__main__":
    unittest.main()
