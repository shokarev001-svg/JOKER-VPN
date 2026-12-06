import contextlib
import http.server
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest
from unittest.mock import patch

import shield_monitor as m


class ShieldTests(unittest.TestCase):
    def test_backup_integrity_retention_permissions_and_source(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            source = root / "source.sqlite3"
            with contextlib.closing(sqlite3.connect(source)) as db:
                db.execute("CREATE TABLE members (expires INTEGER)")
                db.execute("INSERT INTO members VALUES (9999999999)")
                db.commit()
            original = source.read_bytes()
            for _ in range(3):
                latest = m.backup(source, root / "backups", keep=2)
            self.assertEqual(len(list(latest.parent.glob("ledger-*.sqlite3"))), 2)
            self.assertEqual(latest.stat().st_mode & 0o777, 0o600)
            with contextlib.closing(sqlite3.connect(latest)) as db:
                self.assertEqual(db.execute("PRAGMA integrity_check").fetchone(), ("ok",))
                self.assertEqual(db.execute("SELECT COUNT(*) FROM members").fetchone(), (1,))
            self.assertEqual(source.read_bytes(), original)
            self.assertEqual(m.db_counts(source), 1)

    def test_backup_freshness_permissions_and_future_dates(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work) / "backups"
            folder.mkdir(mode=0o700)
            now = 1767225600
            self.assertFalse(m.backup_fresh(folder, now))
            stamp = m.datetime.datetime.fromtimestamp(now - 3600, m.datetime.timezone.utc)
            fresh = folder / ("ledger-" + stamp.strftime("%Y%m%dT%H%M%S%fZ") + ".sqlite3")
            fresh.write_bytes(b"test")
            fresh.chmod(0o600)
            self.assertTrue(m.backup_fresh(folder, now))
            self.assertFalse(m.backup_fresh(folder, now + 36 * 3600))
            self.assertFalse(m.backup_fresh(folder, now - 7200))
            fresh.chmod(0o644)
            self.assertFalse(m.backup_fresh(folder, now))
            fresh.chmod(0o600)
            folder.chmod(0o755)
            self.assertFalse(m.backup_fresh(folder, now))
            folder.chmod(0o700)
            original = folder / "original"
            fresh.rename(original)
            fresh.symlink_to(original)
            self.assertFalse(m.backup_fresh(folder, now))

    def test_unsafe_backup_destination_and_retention_rejected(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            source = root / "source.sqlite3"
            with contextlib.closing(sqlite3.connect(source)) as db:
                db.execute("CREATE TABLE members (expires INTEGER)")
            folder = root / "backups"
            folder.mkdir(mode=0o755)
            with self.assertRaises(OSError):
                m.backup(source, folder)
            self.assertEqual(list(folder.iterdir()), [])
            folder.chmod(0o700)
            with self.assertRaises(ValueError):
                m.backup(source, folder, keep=0)
            self.assertEqual(list(folder.iterdir()), [])

    def test_missing_source_not_created(self):
        with tempfile.TemporaryDirectory() as work:
            source = Path(work) / "missing.sqlite3"
            with self.assertRaises((OSError, sqlite3.Error)):
                m.backup(source, Path(work) / "backups")
            self.assertFalse(source.exists())

    def test_bad_database_does_not_replace_valid_backup(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            source = root / "source.sqlite3"
            with contextlib.closing(sqlite3.connect(source)) as db:
                db.execute("CREATE TABLE members (expires INTEGER)")
                db.commit()
            good = m.backup(source, root / "backups")
            source.write_bytes(b"bad database")
            with self.assertRaises(sqlite3.Error):
                m.backup(source, root / "backups")
            self.assertEqual(list(good.parent.iterdir()), [good])

    def test_api_requires_expected_error_without_credentials(self):
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass
            def do_POST(self):
                assert self.path == "/v1/status"
                assert not self.headers.get("Authorization")
                assert self.rfile.read(int(self.headers["Content-Length"])) == b"{}"
                self.send_response(401)
                self.end_headers()
                self.wfile.write(b'{"error":"invalid_token"}')
        with http.server.HTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                self.assertTrue(m.api("127.0.0.1", server.server_port))
            finally:
                server.shutdown()
                thread.join()

    def test_health_never_starts_docker_and_only_recovers_failed_activation(self):
        with tempfile.TemporaryDirectory() as work:
            with patch.object(m, "STATE", Path(work)), patch.object(m, "service", return_value="inactive"), patch.object(m, "command", return_value=(1, "")) as cmd, patch.object(m, "tcp", return_value=False), patch.object(m, "api", return_value=False), patch.object(m, "db_counts", return_value=0):
                self.assertEqual(m.health(True), 1)
                self.assertFalse(any("start" in call.args for call in cmd.call_args_list))
            with patch.object(m, "STATE", Path(work)), patch.object(m, "service", return_value="failed"), patch.object(m, "command", return_value=(1, "")) as cmd, patch.object(m, "tcp", return_value=False), patch.object(m, "api", return_value=False), patch.object(m, "db_counts", return_value=0):
                m.health(True)
                m.health(True)
                starts = [call.args for call in cmd.call_args_list if "start" in call.args]
                self.assertEqual(starts, [("systemctl", "start", "joker-activation.service")])


if __name__ == "__main__":
    unittest.main()
