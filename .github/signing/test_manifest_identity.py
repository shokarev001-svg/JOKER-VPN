import unittest

from manifest_identity import ANDROID, PACKAGE, verify_manifest


def manifest(authorities=None, package=PACKAGE, extra=""):
    provider = "" if authorities is None else (
        f'<provider android:name="x.Provider" android:authorities="{authorities}"/>')
    return (f'<manifest xmlns:android="{ANDROID[1:-1]}" package="{package}" {extra}>'
            f'<application>{provider}</application></manifest>')


class ManifestIdentityTests(unittest.TestCase):
    def test_accepts_unique_package_scoped_authorities(self):
        self.assertEqual(verify_manifest(manifest(
            PACKAGE + ".files;" + PACKAGE + ".preferences")), 2)

    def test_rejects_wrong_package_and_shared_user(self):
        for text in (manifest(PACKAGE + ".files", package="com.fake.vpn"),
                     manifest(PACKAGE + ".files", extra='android:sharedUserId="legacy"')):
            with self.subTest(text=text), self.assertRaises(ValueError):
                verify_manifest(text)

    def test_rejects_missing_empty_duplicate_or_legacy_authority(self):
        for authorities in (None, "", PACKAGE + ".files;",
                            PACKAGE + ".files;" + PACKAGE + ".files",
                            "com.joker.vpn.preview.files", "com.v2ray.ang.files"):
            with self.subTest(authorities=authorities), self.assertRaises(ValueError):
                verify_manifest(manifest(authorities))

    def test_rejects_malformed_xml(self):
        with self.assertRaises(ValueError):
            verify_manifest("<manifest")


if __name__ == "__main__":
    unittest.main()
