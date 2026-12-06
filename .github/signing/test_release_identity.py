from pathlib import Path
import tempfile
import unittest

from release_identity import CERTIFICATE, PACKAGE, apk_digest, verify_badging, verify_outputs

GOOD_SIGN = "Verified using v2 scheme (APK Signature Scheme v2): true\nSigner #1 certificate SHA-256 digest: " + CERTIFICATE + "\n"
GOOD_BADGING = "package: name='" + PACKAGE + "' versionCode='100123' versionName='2.3.14'\n"


class ReleaseIdentityTests(unittest.TestCase):
    def test_valid_identity(self):
        self.assertEqual(verify_outputs(GOOD_SIGN, GOOD_BADGING), 100123)

    def test_reject_wrong_signer_and_multiple_signers(self):
        for signing in (GOOD_SIGN.replace(CERTIFICATE, "0"*64),
                        GOOD_SIGN + "Signer #2 certificate SHA-256 digest: " + CERTIFICATE + "\n",
                        ""):
            with self.assertRaises(ValueError):
                verify_outputs(signing, GOOD_BADGING)

    def test_reject_wrong_package_debug_and_old_signature(self):
        for badging in (GOOD_BADGING.replace(PACKAGE, "com.fake.vpn"),
                        GOOD_BADGING + "application-debuggable\n",
                        GOOD_BADGING.replace("100123", "754")):
            with self.assertRaises(ValueError):
                verify_outputs(GOOD_SIGN, badging)
        with self.assertRaises(ValueError):
            verify_outputs(GOOD_SIGN.replace("v2", "v1"), GOOD_BADGING)

    def test_exact_build_version(self):
        self.assertEqual(verify_badging(GOOD_BADGING, 100123), 100123)
        self.assertEqual(verify_outputs(GOOD_SIGN, GOOD_BADGING, 100123), 100123)
        for version in (100122, 100124):
            with self.assertRaises(ValueError):
                verify_badging(GOOD_BADGING, version)
            with self.assertRaises(ValueError):
                verify_outputs(GOOD_SIGN, GOOD_BADGING, version)

    def test_digest_changes_when_file_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.apk"
            path.write_bytes(b"synthetic unsigned fixture")
            before = apk_digest(path)
            path.write_bytes(b"modified fixture")
            self.assertNotEqual(before, apk_digest(path))
