from pathlib import Path
import subprocess
import tempfile
import unittest

from history_secret_audit import audit, classify


class HistoryAuditTests(unittest.TestCase):
    def test_patterns_and_public_certificates(self):
        self.assertEqual(classify(b"-----BEGIN CERTIFICATE-----"), set())
        self.assertEqual(classify(b"-----BEGIN " + b"PRIVATE KEY-----"), {"private_key"})
        self.assertEqual(classify(b"gh" + b"p_" + b"A"*36), {"github_token"})
        self.assertEqual(classify(b"AK" + b"IA" + b"Z"*16), {"aws_access_id"})

    def test_deleted_file_is_detected_in_reachable_history(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def git(*args):
                subprocess.run(["git", *args], cwd=root, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            git("init")
            git("config", "user.email", "test@example.invalid")
            git("config", "user.name", "test")
            path = root / "dummy.jks"
            path.write_bytes(b"synthetic fixture")
            git("add", ".")
            git("commit", "-m", "fixture")
            git("rm", "dummy.jks")
            git("commit", "-m", "remove fixture")
            result = audit(root)
            self.assertEqual(result["risky_historical_paths"], 1)
            self.assertEqual(result["blobs_scanned"], 1)
            self.assertEqual(result["oversize_blobs_skipped"], 0)
