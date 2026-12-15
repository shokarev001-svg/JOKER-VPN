import unittest
from release_identity import CERTIFICATE, PACKAGE
from subscriber_upgrade import check_upgrade


class SubscriberUpgradeTests(unittest.TestCase):
    def identity(self, version, package=PACKAGE, certificate=CERTIFICATE):
        return {"package": package, "certificate_sha256": certificate,
                "version_code": version, "apk_sha256": "a" * 64}

    def test_newer_official_apk(self):
        result = check_upgrade(self.identity(4100026), self.identity(4100027))
        self.assertTrue(result["package_signature_version_compatible"])
        self.assertFalse(result["device_upgrade_verified"])
        self.assertFalse(result["subscription_preserved_verified"])

    def test_reject_isolated_test_package(self):
        with self.assertRaises(ValueError):
            check_upgrade(self.identity(4100026),
                          self.identity(4100027, package="com.joker.vpn.shieldtest.stable"))

    def test_reject_different_certificate(self):
        with self.assertRaises(ValueError):
            check_upgrade(self.identity(4100026),
                          self.identity(4100027, certificate="0" * 64))

    def test_reject_downgrade_and_equal(self):
        for version in (4100025, 4100026):
            with self.subTest(version=version), self.assertRaises(ValueError):
                check_upgrade(self.identity(4100026), self.identity(version))
