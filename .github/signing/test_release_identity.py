from pathlib import Path
import tempfile
import unittest

from release_identity import CERTIFICATE, PACKAGE, apk_digest, playstore_arm64_version, verify_badging, verify_outputs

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

    def test_permanent_playstore_version_lineage(self):
        # The arm64 manifest from permanent run 47550341436 (workflow run number 21).
        previous = GOOD_BADGING.replace("100123", "4100021")
        expected = playstore_arm64_version(21)
        self.assertEqual(verify_badging(previous, expected), 4100021)
        self.assertEqual(verify_outputs(GOOD_SIGN, previous, expected), 4100021)

        next_version = playstore_arm64_version(22)
        self.assertEqual(next_version, 4100022)
        for wrong in ("100022", "4100021", "4100023"):
            with self.subTest(version=wrong):
                manifest = GOOD_BADGING.replace("100123", wrong)
                with self.assertRaises(ValueError):
                    verify_badging(manifest, next_version)
                with self.assertRaises(ValueError):
                    verify_outputs(GOOD_SIGN, manifest, next_version)

    def test_sdk37_signer_label(self):
        signing = GOOD_SIGN.replace("Signer #1", "V3.0 Signer:")
        self.assertEqual(verify_outputs(signing, GOOD_BADGING), 100123)
        self.assertEqual(verify_outputs(signing + "Number of signers: 1\n", GOOD_BADGING), 100123)

    def test_sdk37_rejects_wrong_or_ambiguous_certificates(self):
        signing = GOOD_SIGN.replace("Signer #1", "V3.0 Signer:")
        for invalid in (
            signing.replace(CERTIFICATE, "0" * 64),
            signing + "V3.0 Signer: certificate SHA-256 digest: " + CERTIFICATE + "\n",
            signing + "Signer #2 certificate SHA-256 digest: " + CERTIFICATE + "\n",
            signing + "Number of signers: 2\n",
            signing.replace("V3.0 Signer:", "Source Stamp Signer"),
            signing.replace("v2", "v1"),
        ):
            with self.subTest(signing=invalid), self.assertRaises(ValueError):
                verify_outputs(invalid, GOOD_BADGING)

    def test_digest_changes_when_file_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.apk"
            path.write_bytes(b"synthetic unsigned fixture")
            before = apk_digest(path)
            path.write_bytes(b"modified fixture")
            self.assertNotEqual(before, apk_digest(path))
