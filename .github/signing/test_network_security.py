import unittest

from network_security import verify_network_security


def config(cleartext="false", certificates='<certificates src="system" />', extra=""):
    return (
        '<network-security-config>'
        f'<base-config cleartextTrafficPermitted="{cleartext}">'
        f'<trust-anchors>{certificates}</trust-anchors>{extra}'
        '</base-config></network-security-config>'
    )


class NetworkSecurityTests(unittest.TestCase):
    def test_accepts_https_with_system_ca_only(self):
        verify_network_security(config())

    def test_rejects_cleartext_or_missing_policy(self):
        for value in ("true", "", "False"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                verify_network_security(config(cleartext=value))

    def test_rejects_user_or_multiple_trust_anchors(self):
        for certificates in (
            '<certificates src="user" />',
            '<certificates src="system" /><certificates src="user" />',
            '<certificates src="system" overridePins="true" />',
        ):
            with self.subTest(certificates=certificates), self.assertRaises(ValueError):
                verify_network_security(config(certificates=certificates))

    def test_rejects_domain_overrides_and_malformed_xml(self):
        for text in (
            config(extra='<domain-config cleartextTrafficPermitted="true" />'),
            '<network-security-config><base-config>',
        ):
            with self.subTest(text=text), self.assertRaises(ValueError):
                verify_network_security(text)


if __name__ == "__main__":
    unittest.main()
