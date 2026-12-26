import unittest

from manifest_identity import ANDROID, EXPECTED_AUTHORITIES, PACKAGE, compiled_network_configs, verify_manifest


def manifest(authorities=None, package=PACKAGE, extra="", allow_backup="false", uses_cleartext="false",
             network_config="@xml/network_security_config"):
    provider = ""
    if authorities is not None:
        for authority in authorities.split(";"):
            name = ("androidx.startup.InitializationProvider" if authority.endswith(".androidx-startup")
                    else "androidx.core.content.FileProvider")
            grant = ' android:grantUriPermissions="true"' if authority.endswith(".cache") else ""
            provider += (f'<provider android:name="{name}" android:authorities="{authority}" '
                         f'android:exported="false"{grant}/>')
    return (f'<manifest xmlns:android="{ANDROID[1:-1]}" package="{package}" {extra}>'
            f'<application android:allowBackup="{allow_backup}" android:usesCleartextTraffic="{uses_cleartext}" '
            f'android:networkSecurityConfig="{network_config}">'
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

    def test_rejects_missing_or_unreviewed_network_security_config(self):
        for value in ("", "@xml/debug_network_security", "network_security_config"):
            with self.subTest(network_config=value), self.assertRaises(ValueError):
                verify_manifest(manifest(GOOD, network_config=value))

    def test_accepts_only_compiled_id_mapped_to_reviewed_network_resource(self):
        for resources in (
            "resource 0x7F160009 com.joker.vpn.app:xml/network_security_config",
            "resource 0x7F160009 xml/network_security_config",
        ):
            with self.subTest(resources=resources):
                allowed = compiled_network_configs(resources)
                for reference in (
                    "@xml/network_security_config",
                    "@0x7f160009",
                    "@ref/0x7f160009",
                ):
                    with self.subTest(reference=reference):
                        self.assertEqual(
                            verify_manifest(manifest(GOOD, network_config=reference), allowed),
                            2,
                        )
        allowed = compiled_network_configs(resources)
        with self.assertRaises(ValueError):
            verify_manifest(manifest(GOOD, network_config="@0x7f160010"), allowed)

    def test_rejects_missing_or_ambiguous_compiled_network_resource(self):
        for resources in (
            "",
            "resource 0x7f160009 other_name",
            "resource 0x7f160009 network_security_config\n"
            "resource 0x7f160010 com.joker:xml/network_security_config",
        ):
            with self.subTest(resources=resources), self.assertRaises(ValueError):
                compiled_network_configs(resources)

    def test_rejects_missing_empty_duplicate_legacy_or_unreviewed_authority(self):
        first = sorted(EXPECTED_AUTHORITIES)[0]
        for authorities in (None, "", first + ";", first + ";" + first,
                            "com.joker.vpn.preview.files", "com.v2ray.ang.files",
                            GOOD + ";" + PACKAGE + ".unreviewed"):
            with self.subTest(authorities=authorities), self.assertRaises(ValueError):
                verify_manifest(manifest(authorities))

    def test_rejects_unreviewed_provider_properties_with_identical_authorities(self):
        reviewed = manifest(GOOD)
        changes = (
            ('android:exported="false"', 'android:exported="true"', "provider must not be exported"),
            (' android:exported="false"', '', "provider must not be exported"),
            ('androidx.startup.InitializationProvider', 'x.Provider', "unexpected provider implementation"),
            (' android:grantUriPermissions="true"', '', "unexpected provider URI grant policy"),
            ('android:name="androidx.startup.InitializationProvider"',
             'android:name="androidx.startup.InitializationProvider" android:grantUriPermissions="true"',
             "unexpected provider URI grant policy"),
        )
        for before, after, error in changes:
            with self.subTest(error=error, replacement=after), self.assertRaisesRegex(ValueError, error):
                verify_manifest(reviewed.replace(before, after, 1))

    def test_rejects_combining_reviewed_authorities_under_one_provider(self):
        text = manifest(GOOD)
        start = text.index("<provider")
        end = text.index("</application>")
        provider = (f'<provider android:name="androidx.core.content.FileProvider" '
                    f'android:authorities="{GOOD}" android:exported="false" android:grantUriPermissions="true"/>')
        with self.assertRaisesRegex(ValueError, "single reviewed authority"):
            verify_manifest(text[:start] + provider + text[end:])

    def test_rejects_malformed_xml(self):
        with self.assertRaises(ValueError):
            verify_manifest("<manifest")


if __name__ == "__main__":
    unittest.main()
