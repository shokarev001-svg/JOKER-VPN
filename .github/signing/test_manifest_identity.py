import unittest

from manifest_identity import ANDROID, EXPECTED_AUTHORITIES, PACKAGE, verify_manifest


def manifest(authorities=None, package=PACKAGE, extra="", allow_backup="false", uses_cleartext="false"):
    provider = "" if authorities is None else (
        f'<provider android:name="x.Provider" android:authorities="{authorities}"/>')
    return (f'<manifest xmlns:android="{ANDROID[1:-1]}" package="{package}" {extra}>'
            f'<application android:allowBackup="{allow_backup}" android:usesCleartextTraffic="{uses_cleartext}">'
            f'{provider}</application></manifest>')


GOOD = ";".join(sorted(EXPECTED_AUTHORITIES))


class ManifestIdentityTests(unittest.TestCase):
    def test_accepts_exact_reviewed_authorities(self):
        self.assertEqual(verify_manifest(manifest(GOOD)), 2)

    def test_rejects_wrong_package_and_shared_user(self):
        for text in (manifest(GOOD, package="com.fake.vpn"),
                     manifest(GOOD, extra='android:sharedUserId="legacy"')):
            with self.subTest(text=text), self.assertRaises(ValueError):
                verify_manifest(text)

    def test_rejects_enabled_missing_or_malformed_backup_policy(self):
        for value in ("true", "", "False"):
            with self.subTest(allow_backup=value), self.assertRaises(ValueError):
                verify_manifest(manifest(GOOD, allow_backup=value))

    def test_rejects_enabled_or_malformed_cleartext_policy(self):
        for value in ("true", "", "False"):
            with self.subTest(uses_cleartext=value), self.assertRaises(ValueError):
                verify_manifest(manifest(GOOD, uses_cleartext=value))

    def test_rejects_missing_empty_duplicate_legacy_or_unreviewed_authority(self):
        first = sorted(EXPECTED_AUTHORITIES)[0]
        for authorities in (None, "", first + ";", first + ";" + first,
                            "com.joker.vpn.preview.files", "com.v2ray.ang.files",
                            GOOD + ";" + PACKAGE + ".unreviewed"):
            with self.subTest(authorities=authorities), self.assertRaises(ValueError):
                verify_manifest(manifest(authorities))

    def test_rejects_malformed_xml(self):
        with self.assertRaises(ValueError):
            verify_manifest("<manifest")


if __name__ == "__main__":
    unittest.main()
