import contextlib
import http.server
import json
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
import threading
import unittest
from unittest.mock import patch

import shield_monitor as m
from restore_check import verify_backup
from server import Ledger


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

    def test_scheduled_backup_restores_committed_wal_and_rejects_stale_membership(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            source = root / "source.sqlite3"
            ledger = Ledger(source)
            source.chmod(0o600)
            original_owner, new_owner = "a" * 64, "b" * 64
            ledger.status(original_owner, ledger.issue(7))
            folder = root / "backups"

            # Pin a read snapshot so the transfer is committed to the WAL
            # but has not reached the main file when SHIELD takes the copy.
            with ledger.connect() as wal_connection:
                self.assertEqual(wal_connection.execute("PRAGMA journal_mode=WAL").fetchone(), ("wal",))
                stale = m.backup(source, folder, keep=2)
                wal_connection.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
                wal_connection.execute("BEGIN")
                wal_connection.execute("SELECT COUNT(*) FROM members").fetchone()
                before_transfer = source.read_bytes()
                self.assertTrue(ledger.transfer_membership(ledger.digest(original_owner), ledger.digest(new_owner)))
                self.assertEqual(source.read_bytes(), before_transfer)
                self.assertGreater((root / "source.sqlite3-wal").stat().st_size, 0)
                current = m.backup(source, folder, keep=2)
                current_bytes = current.read_bytes()
                stale_bytes = stale.read_bytes()

                with self.assertRaisesRegex(ValueError, "security state differs"):
                    verify_backup(stale, reference=source)
                verify_backup(current, reference=source)

                self.assertEqual(source.read_bytes(), before_transfer)
                self.assertEqual(current.read_bytes(), current_bytes)
                self.assertEqual(stale.read_bytes(), stale_bytes)

    def test_backup_retention_ignores_unrecognized_and_future_files(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            source = root / "source.sqlite3"
            with contextlib.closing(sqlite3.connect(source)) as db:
                db.execute("CREATE TABLE members (expires INTEGER)")
                db.commit()
            folder = root / "backups"
            folder.mkdir(mode=0o700)
            unrelated = [folder / "ledger-manual.sqlite3",
                         folder / "ledger-99990101T000000000000Z.sqlite3",
                         folder / "ledger-99999999T000000000000Z.sqlite3"]
            for path in unrelated:
                path.write_bytes(b"fixture")
                path.chmod(0o600)
            result = m.backup(source, folder, keep=1)
            self.assertTrue(result.is_file())
            self.assertTrue(all(path.read_bytes() == b"fixture" for path in unrelated))

    def test_backup_sync_failure_preserves_previous_copy_until_retry(self):
        for fail_directory_sync in (False, True):
            with self.subTest(fail_directory_sync=fail_directory_sync), tempfile.TemporaryDirectory() as work:
                root = Path(work)
                source = root / "source.sqlite3"
                with contextlib.closing(sqlite3.connect(source)) as db:
                    db.execute("CREATE TABLE members (expires INTEGER)")
                    db.execute("INSERT INTO members VALUES (1)")
                    db.commit()
                folder = root / "backups"
                previous = m.backup(source, folder, keep=1)
                with contextlib.closing(sqlite3.connect(source)) as db:
                    db.execute("UPDATE members SET expires = 2")
                    db.commit()

                sync = os.fsync
                synced = []

                def fail_sync(fd):
                    is_directory = stat.S_ISDIR(os.fstat(fd).st_mode)
                    synced.append(is_directory)
                    if is_directory == fail_directory_sync:
                        raise OSError("simulated sync failure")
                    sync(fd)

                with patch.object(m.os, "fsync", side_effect=fail_sync):
                    with self.assertRaisesRegex(OSError, "simulated sync failure"):
                        m.backup(source, folder, keep=1)

                self.assertEqual(synced, [False, True] if fail_directory_sync else [False])
                self.assertEqual(len(m.scheduled_backups(folder)), 2 if fail_directory_sync else 1)
                self.assertEqual(list(folder.glob(".ledger-*")), [])
                with contextlib.closing(sqlite3.connect(previous)) as db:
                    self.assertEqual(db.execute("SELECT expires FROM members").fetchone(), (1,))
                latest = m.backup(source, folder, keep=1)
                self.assertEqual(m.scheduled_backups(folder), [latest])
                with contextlib.closing(sqlite3.connect(latest)) as db:
                    self.assertEqual(db.execute("SELECT expires FROM members").fetchone(), (2,))

    def test_unsafe_backup_entries_do_not_displace_protected_copies(self):
        for kind in ("symlink", "directory", "public", "empty"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as work:
                root = Path(work)
                source = root / "source.sqlite3"
                with contextlib.closing(sqlite3.connect(source)) as db:
                    db.execute("CREATE TABLE members (expires INTEGER)")
                    db.execute("INSERT INTO members VALUES (9999999999)")
                    db.commit()
                folder = root / "backups"
                previous = m.backup(source, folder, keep=2)
                previous = previous.rename(folder / "ledger-20000101T000000000000Z.sqlite3")
                unsafe = folder / "ledger-20000102T000000000000Z.sqlite3"
                if kind == "symlink":
                    unsafe.symlink_to(source)
                elif kind == "directory":
                    unsafe.mkdir()
                else:
                    unsafe.write_bytes(b"fixture" if kind == "public" else b"")
                    unsafe.chmod(0o644 if kind == "public" else 0o600)
                original = source.read_bytes()

                latest = m.backup(source, folder, keep=2)
                self.assertEqual(set(folder.iterdir()), {previous, latest, unsafe})
                self.assertEqual(m.db_counts(previous), 1)
                self.assertEqual(m.db_counts(latest), 1)
                self.assertEqual(source.read_bytes(), original)

    def test_backup_freshness_ignores_unrecognized_names(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            now = 1767225600
            stamp = m.datetime.datetime.fromtimestamp(now - 3600, m.datetime.timezone.utc)
            fresh = folder / ("ledger-" + stamp.strftime("%Y%m%dT%H%M%S%fZ") + ".sqlite3")
            fresh.write_bytes(b"fixture")
            fresh.chmod(0o600)
            (folder / "ledger-manual.sqlite3").write_bytes(b"fixture")
            self.assertTrue(m.backup_fresh(folder, now))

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

    def test_unrelated_sqlite_database_cannot_displace_last_ledger(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            source = root / "source.sqlite3"
            unrelated = root / "unrelated.sqlite3"
            folder = root / "backups"
            with contextlib.closing(sqlite3.connect(source)) as db:
                db.execute("CREATE TABLE members (expires INTEGER)")
                db.execute("INSERT INTO members VALUES (9999999999)")
                db.commit()
            previous = m.backup(source, folder, keep=1)
            with contextlib.closing(sqlite3.connect(unrelated)) as db:
                db.execute("CREATE TABLE settings (value INTEGER)")
                self.assertEqual(db.execute("PRAGMA integrity_check").fetchone(), ("ok",))
            with self.assertRaises(sqlite3.DatabaseError):
                m.backup(unrelated, folder, keep=1)
            self.assertEqual(list(folder.iterdir()), [previous])
            self.assertEqual(m.db_counts(previous), 1)
            latest = m.backup(source, folder, keep=1)
            self.assertEqual(list(folder.iterdir()), [latest])
            self.assertEqual(m.db_counts(latest), 1)

    def test_endpoint_report_all_tcp_combinations(self):
        cases = [
            (True, True, "both_tcp_reachable"),
            (True, False, "primary_tcp_only"),
            (False, True, "reserve_tcp_only_needs_device_test"),
            (False, False, "neither_tcp_reachable"),
        ]
        for primary, reserve, expected in cases:
            with self.subTest(state=expected):
                with patch.object(m, "tcp", side_effect=[primary, reserve]), patch.object(m, "api", side_effect=[True, False]) as api, patch.object(m, "command") as command:
                    result = m.endpoint_report()
                    self.assertEqual(result["state"], expected)
                    self.assertEqual(result["scope"], "VPS-local")
                    self.assertFalse(result["automatic_switch"])
                    self.assertEqual(result["endpoints"]["primary"]["vpn_handshake"], "not_tested")
                    self.assertEqual(result["endpoints"]["reserve"]["vpn_handshake"], "not_tested")
                    self.assertFalse(result["endpoints"]["reserve"]["subscription_api_tls"])
                    self.assertEqual(api.call_count, 2)
                    command.assert_not_called()

    def test_endpoint_report_tls_success_is_not_vpn_success(self):
        with patch.object(m, "tcp", return_value=True), patch.object(m, "api", return_value=True):
            result = m.endpoint_report()
            self.assertTrue(all(e["subscription_api_tls"] for e in result["endpoints"].values()))
            self.assertTrue(all(e["vpn_handshake"] == "not_tested" for e in result["endpoints"].values()))
            self.assertFalse(result["automatic_switch"])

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

    def test_late_older_health_publication_keeps_newer_observation(self):
        with tempfile.TemporaryDirectory() as work:
            directory = Path(work)
            first = {"status": "OK", "observation_started_unix_ns": 10}
            second = {"status": "DEGRADED", "observation_started_unix_ns": 20}
            dump = json.dump
            temporary_paths = []

            def overlapping_dump(report, handle, **kwargs):
                temporary_paths.append(Path(handle.name))
                if report == first:
                    self.assertTrue(m.write_health_report(second))
                dump(report, handle, **kwargs)

            with patch.object(m, "STATE", directory), \
                 patch.object(m.json, "dump", side_effect=overlapping_dump):
                self.assertFalse(m.write_health_report(first))
            self.assertEqual(len(set(temporary_paths)), 2)
            self.assertEqual(json.loads((directory / "health.json").read_text()), second)
            self.assertEqual(list(directory.glob(".health-*")), [])

    def test_future_or_legacy_report_does_not_block_replacement(self):
        with tempfile.TemporaryDirectory() as work:
            directory = Path(work)
            destination = directory / "health.json"
            report = {"status": "OK", "observation_started_unix_ns": 10}
            with patch.object(m, "STATE", directory), patch.object(m.time, "time_ns", return_value=100):
                for previous in ({}, {"observation_started_unix_ns": 200}):
                    destination.write_text(json.dumps(previous), encoding="utf-8")
                    self.assertTrue(m.write_health_report(report))
                    self.assertEqual(json.loads(destination.read_text()), report)

    def test_failed_health_publication_keeps_previous_report(self):
        with tempfile.TemporaryDirectory() as work:
            directory = Path(work)
            report = directory / "health.json"
            with patch.object(m, "STATE", directory):
                m.write_health_report({"status": "OK", "observation_started_unix_ns": 10})
                before = report.read_bytes()
                with patch.object(m.os, "replace", side_effect=OSError):
                    with self.assertRaises(OSError):
                        m.write_health_report({"status": "DEGRADED", "observation_started_unix_ns": 20})
            self.assertEqual(report.read_bytes(), before)
            self.assertEqual(list(directory.glob(".health-*")), [])

    def test_recovery_serializes_concurrent_attempts_and_keeps_cooldown(self):
        with tempfile.TemporaryDirectory() as work:
            nested = []

            def start(*args):
                nested.append(m.recover_activation())
                return (1, "")

            with patch.object(m, "STATE", Path(work)), \
                 patch.object(m, "service", return_value="failed"), \
                 patch.object(m, "command", side_effect=start) as command:
                self.assertEqual(m.recover_activation(), "start_failed")
                self.assertEqual(nested, ["busy"])
                self.assertEqual(m.recover_activation(), "cooldown")
                command.assert_called_once_with("systemctl", "start", "joker-activation.service")

    def test_recovery_cooldown_survives_wall_clock_changes_during_same_boot(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            boot_id = folder / "boot-id"
            boot_id.write_text("test-boot\n")
            with (
                patch.object(m, "STATE", folder),
                patch.object(m, "BOOT_ID", boot_id, create=True),
                patch.object(m, "service", return_value="failed"),
                patch.object(m, "command", return_value=(0, "")) as start,
                patch.object(m.time, "time", side_effect=[1000, 100000, 900]),
                patch.object(m.time, "clock_gettime", side_effect=[1000, 1599, 1600]),
            ):
                self.assertEqual(m.recover_activation(), "start_requested")
                self.assertEqual(m.recover_activation(), "cooldown")
                self.assertEqual(m.recover_activation(), "start_requested")
                self.assertEqual(start.call_count, 2)

    def test_recovery_respects_wall_marker_after_boot_change(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            boot_id = folder / "boot-id"
            boot_id.write_text("current-boot\n")
            (folder / "last-recovery-boot").write_text("previous-boot 5000\n")
            (folder / "last-recovery").write_text("1200")
            with (
                patch.object(m, "STATE", folder),
                patch.object(m, "BOOT_ID", boot_id),
                patch.object(m, "service", return_value="failed"),
                patch.object(m, "command", return_value=(0, "")) as start,
                patch.object(m.time, "time", side_effect=[1799, 1800]),
                patch.object(m.time, "clock_gettime", side_effect=[599, 600]),
            ):
                self.assertEqual(m.recover_activation(), "cooldown")
                start.assert_not_called()
                self.assertEqual(m.recover_activation(), "start_requested")
                start.assert_called_once_with("systemctl", "start", "joker-activation.service")
            self.assertEqual((folder / "last-recovery").read_text(), "1800")
            self.assertEqual((folder / "last-recovery-boot").read_text(), "current-boot 600\n")

    def test_recovery_rechecks_local_failure_before_start(self):
        with tempfile.TemporaryDirectory() as work:
            with patch.object(m, "STATE", Path(work)), \
                 patch.object(m, "service", return_value="active"), \
                 patch.object(m, "command") as command:
                self.assertEqual(m.recover_activation(), "failure_no_longer_confirmed")
                self.assertFalse((Path(work) / "last-recovery").exists())
                command.assert_not_called()

    def test_health_uses_one_completed_sync_status_snapshot(self):
        cases = [
            ("inactive", "success", "120000000", (True, True)),
            ("inactive", "success", "119999999", (True, False)),
            ("failed", "exit-code", "299000000", (False, True)),
            ("activating", "success", "299000000", (False, False)),
            ("inactive", "success", "300000001", (True, False)),
            ("inactive", "success", "invalid", (False, False)),
        ]
        for state, result, stamp, expected in cases:
            with self.subTest(state=state, result=result, stamp=stamp), tempfile.TemporaryDirectory() as work:
                def query(*args):
                    if args[:3] == ("systemctl", "show", "joker-vpn-sync.service"):
                        if args[-1] == "--value":
                            # Separate reads can pair an earlier success with a later failed exit.
                            return (0, "success" if args[-2] == "Result" else "299000000")
                        return (0, f"ActiveState={state}\nResult={result}\n"
                                   f"ExecMainExitTimestampMonotonic={stamp}")
                    return (1, "")
                with (
                    patch.object(m, "STATE", Path(work)),
                    patch.object(m, "service", return_value="inactive"),
                    patch.object(m, "command", side_effect=query) as command,
                    patch.object(m.time, "monotonic_ns", return_value=300_000_000_000),
                    patch.object(m.time, "clock_gettime", return_value=300),
                    patch.object(m, "tcp", return_value=False),
                    patch.object(m, "api", return_value=False),
                    patch.object(m, "db_counts", return_value=0),
                ):
                    self.assertEqual(m.health(), 1)
                    report = json.loads((Path(work) / "health.json").read_text())
                self.assertEqual(
                    (report["checks"]["sync_last_result"], report["checks"]["sync_recent"]), expected
                )
                queries = [call for call in command.call_args_list if call.args[:3] ==
                           ("systemctl", "show", "joker-vpn-sync.service")]
                self.assertEqual(len(queries), 1)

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
