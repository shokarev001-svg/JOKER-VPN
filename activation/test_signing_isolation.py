from pathlib import Path
import unittest


class SigningIsolationTests(unittest.TestCase):
    def test_candidate_workflow_boundaries(self):
        workflow = (Path(__file__).resolve().parents[1] / ".github/workflows/joker-signed.yml").read_text()
        build, sign = workflow.split("\n  sign:\n", 1)
        self.assertIn("workflow_dispatch:", build)
        self.assertNotIn("\n  push:", build)
        self.assertIn("default: false", build)
        self.assertNotIn("secrets.JOKER_SIGNING_JSON", build)
        self.assertNotIn("signing/restore.py", build)
        self.assertIn("needs: build", sign)
        self.assertIn("inputs.approve_signing == true", sign)
        self.assertIn("environment: joker-production-signing", sign)
        self.assertIn("refs/heads/feature/joker-activation", sign)
        self.assertNotIn("./gradlew", sign)
        self.assertNotIn("compile-hevtun", sign)
        self.assertLess(sign.index("sha256sum -c"), sign.index("secrets.JOKER_SIGNING_JSON"))
        self.assertIn("apkanalyzer\" resources xml", sign)
        self.assertIn("compiled-network-security.xml", sign)
        self.assertLess(
            sign.index('network_security.py "$RUNNER_TEMP/compiled-network-security.xml"'),
            sign.index("secrets.JOKER_SIGNING_JSON"),
        )
        self.assertIn("5294fbb0c2b0221418464f8e2a70ce3ec1908f5a2b18e9b7786f490cb494adf8", sign)
        self.assertGreaterEqual(sign.count("network_security.py"), 2)
        self.assertGreaterEqual(sign.count("manifest_identity.py"), 2)
        self.assertIn("signed-network-security.xml", sign)
        upload = sign.index("- name: Upload signed phone APK")
        self.assertLess(sign.rindex("network_security.py"), upload)
        self.assertLess(sign.rindex("manifest_identity.py"), upload)
        self.assertIn("if: always()", sign)
