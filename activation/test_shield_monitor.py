import contextlib
import http.server
import io
import json
import os
import sys
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest
from unittest.mock import call, patch

import shield_monitor as m


class ShieldTests(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, {"JOKER_MONITOR_PRIMARY": "8.8.8.8",
                                      "JOKER_MONITOR_RESERVE": "1.1.1.1",
                                      "JOKER_MONITOR_API": "8.8.8.8"}, clear=True)
        env.start()
        self.addCleanup(env.stop)
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        profile = patch.object(m, "PROFILE", Path(work.name) / "endpoint.json")
        profile.start()
        self.addCleanup(profile.stop)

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

    def test_endpoint_report_all_tcp_combinations(self):
        cases = [
            (True, True, "both_tcp_reachable"),
            (True, False, "primary_tcp_only"),
            (False, True, "reserve_tcp_only_needs_device_test"),
            (False, False, "neither_tcp_reachable"),
        ]
        for primary, reserve, expected in cases:
            with self.subTest(state=expected):
                with patch.object(m, "tcp", side_effect=[primary, reserve]), patch.object(m, "api", return_value=True) as api, patch.object(m, "command") as command:
                    result = m.endpoint_report()
                    self.assertEqual(result["state"], expected)
                    self.assertEqual(result["scope"], "VPS-local")
                    self.assertFalse(result["automatic_switch"])
                    self.assertEqual(result["endpoints"]["primary"]["vpn_handshake"], "not_tested")
                    self.assertEqual(result["endpoints"]["reserve"]["vpn_handshake"], "not_tested")
                    self.assertIsNone(result["endpoints"]["reserve"]["subscription_api_tls"])
                    api.assert_called_once_with("8.8.8.8", 8444, tls=True)
                    command.assert_not_called()

    def test_endpoint_report_tls_success_is_not_vpn_success(self):
        with patch.object(m, "tcp", return_value=True), patch.object(m, "api", return_value=True):
            result = m.endpoint_report()
            self.assertTrue(result["endpoints"]["primary"]["subscription_api_tls"])
            self.assertTrue(all(e["vpn_handshake"] == "not_tested" for e in result["endpoints"].values()))
            self.assertFalse(result["automatic_switch"])

    def test_rotated_primary_independent_api_and_stale_saved_profile(self):
        saved = json.dumps({"host": "9.9.9.9", "network": "tcp", "port": 443, "secret": "private"})
        m.PROFILE.write_text(saved)
        os.environ["JOKER_MONITOR_API"] = "8.8.4.4"
        with patch.object(m, "tcp", return_value=True) as tcp, patch.object(m, "api", return_value=True) as api:
            result = m.endpoint_report()
            self.assertEqual(tcp.call_args_list, [call("8.8.8.8", 443), call("1.1.1.1", 443)])
            api.assert_called_once_with("8.8.4.4", 8444, tls=True)
            self.assertTrue(result["api_tls"])
            self.assertIsNone(result["endpoints"]["primary"]["subscription_api_tls"])
            self.assertEqual(result["profile_target"], "mismatch")
            self.assertEqual(m.PROFILE.read_text(), saved)
            for value in ("private", "9.9.9.9", "8.8.8.8", "8.8.4.4"):
                self.assertNotIn(value, json.dumps(result))
            os.environ["JOKER_MONITOR_PRIMARY"] = "9.9.9.9"
            tcp.reset_mock()
            self.assertEqual(m.endpoint_report()["profile_target"], "match")
            self.assertEqual(tcp.call_args_list, [call("9.9.9.9", 443), call("1.1.1.1", 443)])

    def test_no_primary_never_probes_historical_addresses(self):
        del os.environ["JOKER_MONITOR_PRIMARY"]
        with patch.object(m, "tcp") as tcp, patch.object(m, "api") as api:
            self.assertEqual(m.endpoint_report()["state"], "primary_unconfigured")
            tcp.assert_not_called()
            api.assert_not_called()

    def test_invalid_targets_stop_before_network(self):
        for name, value in (("PRIMARY", "127.0.0.1"), ("PRIMARY", "10.0.0.1"),
                            ("PRIMARY", "192.0.0.9"), ("RESERVE", "192.88.99.1"),
                            ("PRIMARY", "::1"), ("RESERVE", "8.8.8.8"),
                            ("RESERVE", "224.1.2.3"), ("API", "169.254.169.254"),
                            ("API", "https://example.org"), ("PRIMARY", "")):
            with self.subTest(name=name, value=value), patch.dict(os.environ, {"JOKER_MONITOR_" + name: value}):
                with patch.object(m, "tcp") as tcp, patch.object(m, "api") as api:
                    self.assertEqual(m.endpoint_report()["state"], "invalid_targets")
                    tcp.assert_not_called()
                    api.assert_not_called()

    def test_single_target_cli_is_read_only_and_returns_primary_tcp_status(self):
        del os.environ["JOKER_MONITOR_RESERVE"]
        del os.environ["JOKER_MONITOR_API"]
        for reachable, expected in ((True, "primary_tcp_no_reserve"), (False, "primary_unreachable_no_reserve")):
            stream = io.StringIO()
            state = m.PROFILE.parent / "no-state"
            with patch.object(sys, "argv", ["monitor", "endpoints"]), patch.object(m, "STATE", state), \
                    patch.object(m, "tcp", return_value=reachable) as tcp, patch.object(m, "api") as api, \
                    patch.object(m, "command") as command, contextlib.redirect_stdout(stream), \
                    patch.object(m.os, "umask"):
                self.assertEqual(m.main(), 0 if reachable else 1)
                result = json.loads(stream.getvalue())
                self.assertEqual(result["state"], expected)
                self.assertEqual(result["profile_target"], "missing")
                self.assertIsNone(result["endpoints"]["reserve"]["tcp_443"])
                self.assertIsNone(result["api_tls"])
                tcp.assert_called_once_with("8.8.8.8", 443)
                command.assert_not_called()
                api.assert_not_called()
                self.assertFalse(state.exists())

    def test_invalid_saved_profile_is_not_a_match(self):
        for data, expected in (("{", "unreadable"), ("[]", "invalid"),
                               ('{"host":"8.8.8.8","port":443.0}', "invalid"),
                               ('{"host":"8.8.8.8","port":443,"network":"udp"}', "mismatch")):
            m.PROFILE.write_text(data)
            self.assertEqual(m.profile_target("8.8.8.8"), expected)

    def test_profile_reader_rejects_special_files_links_and_oversize(self):
        target = m.PROFILE.with_name("source")
        target.write_text(json.dumps({"host": "8.8.8.8", "port": 443, "network": "tcp"}))
        m.PROFILE.symlink_to(target)
        self.assertEqual(m.profile_target("8.8.8.8"), "unreadable")
        m.PROFILE.unlink()
        os.mkfifo(m.PROFILE)
        self.assertEqual(m.profile_target("8.8.8.8"), "unreadable")
        m.PROFILE.unlink()
        m.PROFILE.write_text(target.read_text() + " " * 16385)
        self.assertEqual(m.profile_target("8.8.8.8"), "invalid")

    def test_cli_invalid_targets_and_recovery_cannot_write_or_connect(self):
        with patch.dict(os.environ, {}, clear=True), patch.object(m, "api") as api, \
                patch.object(m, "tcp") as tcp, patch.object(m, "command") as cmd, \
                patch.object(m.os, "umask") as mask, patch.object(m, "STATE") as state, \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            with patch.object(sys, "argv", ["monitor", "endpoints"]):
                self.assertEqual(m.main(), 2)
            with patch.object(sys, "argv", ["monitor", "endpoints", "--recover"]):
                with self.assertRaises(SystemExit) as rejected:
                    m.main()
                self.assertEqual(rejected.exception.code, 2)
            for operation in (api, tcp, cmd, mask, state.mkdir):
                operation.assert_not_called()

    def test_stale_target_alone_degrades_health_without_restart_and_recovers(self):
        def command(*args):
            if args[0] == "docker":
                return 0, "true"
            if "Result" in args:
                return 0, "success"
            return 0, "1000000"

        metrics = dict(memory_available_mib=256, disk_free_mib=1024, disk_free_pct=25,
                       load_1m=0.1, cpu_count=1)
        with patch.object(m, "STATE", m.PROFILE.parent), patch.object(m, "metrics", return_value=metrics), \
                patch.object(m, "command", side_effect=command) as cmd, patch.object(m, "backup_fresh", return_value=True), \
                patch.object(m, "service", return_value="active"), patch.object(m, "tcp", return_value=True), \
                patch.object(m, "api", return_value=True), patch.object(m, "db_counts", return_value=1), \
                patch.object(m.time, "clock_gettime", return_value=2), contextlib.redirect_stdout(io.StringIO()):
            for ip, status in (("9.9.9.9", "DEGRADED"), ("8.8.8.8", "OK")):
                m.PROFILE.write_text(json.dumps({"host": ip, "port": 443, "network": "tcp"}))
                self.assertEqual(m.health(True), int(status == "DEGRADED"))
                data = json.loads((m.STATE / "health.json").read_text())
                self.assertEqual(data["status"], status)
                self.assertEqual(data["checks"]["profile_target_matches"], status == "OK")
                self.assertEqual(data["recovery"], "not_requested")
            self.assertFalse(any("start" in c.args for c in cmd.call_args_list))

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
