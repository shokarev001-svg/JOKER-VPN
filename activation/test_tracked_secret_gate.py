from pathlib import Path
import tempfile
import unittest

from tracked_secret_gate import risky_path, scan


class SecretGateTests(unittest.TestCase):
    def test_private_artifact_names(self):
        for name in ("keys/release.p12", ".env.prod", "db.sqlite3-wal", "id_ed25519", "signing.properties"):
            self.assertTrue(risky_path(name), name)
        for name in (".env.example", "LICENSE", "public-certificate.pem", "signing/restore.py"):
            self.assertFalse(risky_path(name), name)

    def test_marker_across_chunk_boundary_and_no_secret_output(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            marker = b"-----BEGIN " + b"PRIVATE KEY-----"
            (root / "fixture.txt").write_bytes(b"x"*65530 + marker + b"secret-fixture")
            (root / "public.pem").write_bytes(b"-----BEGIN CERTIFICATE-----")
            self.assertEqual(scan(root, ["fixture.txt", "public.pem"]), [("fixture.txt", "private-key-marker")])

    def test_private_file_type_without_reading_contents(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(scan(Path(directory), ["release.jks"]), [("release.jks", "private-file-type")])
