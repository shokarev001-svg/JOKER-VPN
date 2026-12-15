import unittest

from release_identity import CERTIFICATE, PACKAGE
from verify_upgrade_pair import compare


class UpgradePairTest(unittest.TestCase):
    def setUp(self):
        self.old = {"package": PACKAGE, "certificate_sha256": CERTIFICATE,
                    "version_code": 4100026, "apk_sha256": "a" * 64}
        self.new = dict(self.old, version_code=4100027, apk_sha256="b" * 64)

    def test_increasing_official_version(self):
        result = compare(self.old, self.new)
        self.assertEqual(result["apk_identity_preflight"], "PASS")
        self.assertFalse(result["physical_upgrade_verified"])
        self.assertFalse(result["live_subscription_verified"])

    def test_reject_legacy_or_preview_package(self):
        for package in ("com.joker.vpn", "com.joker.vpn.preview"):
            with self.subTest(package=package), self.assertRaises(ValueError):
                compare(dict(self.old, package=package), self.new)

    def test_reject_wrong_signer_on_either_apk(self):
        for old, new in ((dict(self.old, certificate_sha256="c" * 64), self.new),
                         (self.old, dict(self.new, certificate_sha256="c" * 64))):
            with self.assertRaises(ValueError):
                compare(old, new)

    def test_reject_equal_or_lower_version(self):
        for code in (4100026, 4100025):
            with self.subTest(code=code), self.assertRaises(ValueError):
                compare(self.old, dict(self.new, version_code=code))

    def test_reject_identical_digest(self):
        with self.assertRaises(ValueError):
            compare(self.old, dict(self.new, apk_sha256=self.old["apk_sha256"]))


if __name__ == "__main__":
    unittest.main()
