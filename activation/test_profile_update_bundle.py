"""Offline checks for the pinned profile update, with no service or Docker access."""
from pathlib import Path
import subprocess
import tempfile
import unittest


SOURCE = Path(__file__).resolve().parent


class ProfileUpdateBundleTest(unittest.TestCase):
    def shell(self, directory, script, *args):
        subprocess.run(
            ["bash", "-eu", "-c", 'source "$1"; shift\n' + script, "test",
             str(SOURCE / "install_profile_update.sh"), *args],
            cwd=directory, check=True, capture_output=True, text=True,
        )

    def test_staged_bundle_starts_without_repository_imports(self):
        with tempfile.TemporaryDirectory() as work:
            stage = Path(work) / "stage"
            stage.mkdir()
            self.shell(work, 'stage_profile_update "$1" "$2"', SOURCE.as_uri(), stage)
            subprocess.run(["python3", "-E", "-s", "server.py", "--help"],
                           cwd=stage, capture_output=True, check=True)

    def test_rollback_restores_previous_runtime_with_or_without_audit(self):
        for had_audit in (False, True):
            with self.subTest(had_audit=had_audit), tempfile.TemporaryDirectory() as work:
                installed = Path(work) / "installed"
                backup = Path(work) / "backup"
                installed.mkdir()
                backup.mkdir()
                previous = {"server.py": "old server", "vpn_sync.py": "old sync"}
                if had_audit:
                    previous["admin_audit.py"] = "old audit"
                for name, content in previous.items():
                    (installed / name).write_text(content)
                self.shell(work, 'backup_runtime "$1" "$2"', installed, backup)
                for name in ("server.py", "vpn_sync.py", "admin_audit.py"):
                    (installed / name).write_text("new")
                self.shell(work, 'restore_runtime "$1" "$2"', backup, installed)
                self.assertEqual({p.name: p.read_text() for p in installed.iterdir()}, previous)
