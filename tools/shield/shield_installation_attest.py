#!/usr/bin/env python3
"""Offline, read-only attestation of an installed SHIELD candidate."""
import argparse
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tempfile
import unittest

LABEL_RE = re.compile(r"^[a-z][a-z0-9_]{0,47}$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
ALLOWED_PREFIXES = ("opt/joker-shield/", "etc/systemd/system/")
MAX_FILE_SIZE = 2 * 1024 * 1024
MAX_MANIFEST_SIZE = 65536


def validate_manifest(value):
    if type(value) is not dict or set(value) != {"schema", "release_commit", "files"}:
        raise ValueError("invalid manifest schema")
    if value["schema"] != 1 or not COMMIT_RE.fullmatch(str(value["release_commit"])):
        raise ValueError("invalid release identity")
    if not isinstance(value["files"], list) or not value["files"]:
        raise ValueError("empty manifest")
    labels = set()
    paths = set()
    for entry in value["files"]:
        if type(entry) is not dict or set(entry) != {"label", "path", "sha256", "mode"}:
            raise ValueError("invalid file entry")
        label = entry["label"]
        path = entry["path"]
        mode = entry["mode"]
        if not isinstance(label, str) or not LABEL_RE.fullmatch(label) or label in labels:
            raise ValueError("invalid or duplicate label")
        if not isinstance(path, str) or path in paths or not path.startswith(ALLOWED_PREFIXES):
            raise ValueError("invalid or duplicate path")
        pure = PurePosixPath(path)
        if pure.is_absolute() or any(part in ("", ".", "..") for part in pure.parts):
            raise ValueError("unsafe path")
        if not isinstance(entry["sha256"], str) or not SHA_RE.fullmatch(entry["sha256"]):
            raise ValueError("invalid digest")
        if mode is not None and (type(mode) is not int or mode < 0 or mode > 0o777):
            raise ValueError("invalid mode")
        labels.add(label)
        paths.add(path)
    return value


def load_manifest(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or not 2 <= info.st_size <= MAX_MANIFEST_SIZE:
            raise ValueError("unsafe manifest file")
        data = handle.read(MAX_MANIFEST_SIZE + 1)
    if len(data) > MAX_MANIFEST_SIZE:
        raise ValueError("oversized manifest file")
    return validate_manifest(json.loads(data.decode("utf-8")))


def inspect(root, relative, expected_digest, expected_mode):
    current = Path(root)
    try:
        root_info = current.lstat()
    except OSError:
        return "root_unavailable"
    if not stat.S_ISDIR(root_info.st_mode):
        return "unsafe"
    if root_info.st_mode & 0o022:
        return "unsafe_mode"
    parts = PurePosixPath(relative).parts
    for index, part in enumerate(parts):
        current = current / part
        try:
            info = current.lstat()
        except FileNotFoundError:
            return "missing"
        except OSError:
            return "unreadable"
        if stat.S_ISLNK(info.st_mode):
            return "unsafe"
        if index < len(parts) - 1:
            if not stat.S_ISDIR(info.st_mode):
                return "unsafe"
            if info.st_mode & 0o022:
                return "unsafe_mode"
    if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE_SIZE:
        return "unsafe"
    digest = hashlib.sha256()
    try:
        with current.open("rb") as handle:
            for block in iter(lambda: handle.read(65536), b""):
                digest.update(block)
    except OSError:
        return "unreadable"
    actual_mode = stat.S_IMODE(info.st_mode)
    if actual_mode & 0o022:
        return "unsafe_mode"
    if digest.hexdigest() != expected_digest:
        return "content_mismatch"
    if expected_mode is not None and actual_mode != expected_mode:
        return "mode_mismatch"
    return "match"


def attest(manifest, root):
    validate_manifest(manifest)
    results = {
        entry["label"]: inspect(root, entry["path"], entry["sha256"], entry["mode"])
        for entry in manifest["files"]
    }
    return {
        "schema": 1,
        "release_commit": manifest["release_commit"],
        "status": "match" if all(value == "match" for value in results.values()) else "drift",
        "files": results,
        "recovery_action": "none",
        "deployment_authorized": False,
    }


class Tests(unittest.TestCase):
    COMMIT = "a" * 40

    def setUp(self):
        self.work = tempfile.TemporaryDirectory()
        self.addCleanup(self.work.cleanup)
        self.root = Path(self.work.name)
        target = self.root / "opt/joker-shield/shield_monitor.py"
        target.parent.mkdir(parents=True)
        target.write_text("safe candidate\n", encoding="utf-8")
        target.chmod(0o750)
        self.target = target

    def manifest(self):
        digest = hashlib.sha256(self.target.read_bytes()).hexdigest()
        return {"schema": 1, "release_commit": self.COMMIT, "files": [{
            "label": "shield_monitor", "path": "opt/joker-shield/shield_monitor.py",
            "sha256": digest, "mode": 0o750,
        }]}

    def test_exact_candidate_matches_without_authorizing_deployment(self):
        result = attest(self.manifest(), self.root)
        self.assertEqual(result["status"], "match")
        self.assertFalse(result["deployment_authorized"])
        self.assertEqual(result["recovery_action"], "none")

    def test_content_mode_and_missing_drift(self):
        manifest = self.manifest()
        for mutation, expected in (
            (lambda: self.target.write_text("old installed copy\n"), "content_mismatch"),
            (lambda: self.target.chmod(0o700), "mode_mismatch"),
            (lambda: self.target.unlink(), "missing"),
        ):
            with self.subTest(expected=expected):
                self.setUp()
                manifest = self.manifest()
                mutation()
                self.assertEqual(attest(manifest, self.root)["files"]["shield_monitor"], expected)

    def test_optional_mode_still_rejects_writable_installation(self):
        manifest = self.manifest()
        manifest["files"][0]["mode"] = None
        self.assertEqual(attest(manifest, self.root)["files"]["shield_monitor"], "match")
        self.target.chmod(0o770)
        self.assertEqual(attest(manifest, self.root)["files"]["shield_monitor"], "unsafe_mode")

    def test_matching_file_in_writable_parent_does_not_attest(self):
        manifest = self.manifest()
        for directory in (self.root, self.root / "opt", self.target.parent):
            for mode in (0o775, 0o757):
                with self.subTest(directory=directory.name, mode=mode):
                    original = stat.S_IMODE(directory.stat().st_mode)
                    try:
                        directory.chmod(mode)
                        result = attest(manifest, self.root)
                        self.assertEqual(result["status"], "drift")
                        self.assertEqual(result["files"]["shield_monitor"], "unsafe_mode")
                    finally:
                        directory.chmod(original)
        self.assertEqual(attest(manifest, self.root)["status"], "match")

    def test_symlink_and_special_file_are_unsafe(self):
        manifest = self.manifest()
        other = self.root / "other"
        other.write_text("safe candidate\n")
        self.target.unlink()
        self.target.symlink_to(other)
        self.assertEqual(attest(manifest, self.root)["files"]["shield_monitor"], "unsafe")

    def test_manifest_rejects_traversal_duplicates_and_extra_fields(self):
        base = self.manifest()
        variants = []
        bad = json.loads(json.dumps(base))
        bad["files"][0]["path"] = "opt/joker-shield/../secret"
        variants.append(bad)
        bad = json.loads(json.dumps(base))
        bad["files"].append(dict(bad["files"][0]))
        variants.append(bad)
        bad = json.loads(json.dumps(base))
        bad["files"][0]["endpoint"] = "private"
        variants.append(bad)
        for value in variants:
            with self.assertRaises(ValueError):
                validate_manifest(value)

    def test_manifest_input_rejects_unsafe_file_types_and_size(self):
        manifest = self.root / "release.json"
        manifest.write_text(json.dumps(self.manifest()), encoding="utf-8")
        self.assertEqual(load_manifest(manifest), self.manifest())
        link = self.root / "manifest-link"
        link.symlink_to(manifest)
        fifo = self.root / "manifest-fifo"
        os.mkfifo(fifo)
        oversized = self.root / "oversized.json"
        oversized.write_bytes(b" " * 65537)
        for candidate in (link, fifo, oversized):
            with self.subTest(candidate=candidate.name), self.assertRaises((OSError, ValueError)):
                load_manifest(candidate)
        self.assertEqual(load_manifest(manifest), self.manifest())

    def test_cli_error_does_not_disclose_manifest_location(self):
        path = self.root / "restricted-owner-path.json"
        output = io.StringIO()
        with contextlib.redirect_stderr(output), self.assertRaises(SystemExit) as result:
            main(["--manifest", str(path)])
        self.assertEqual(result.exception.code, 2)
        self.assertIn("manifest could not be opened safely", output.getvalue())
        self.assertNotIn(str(path), output.getvalue())

    def test_report_contains_no_paths_or_file_contents(self):
        result = json.dumps(attest(self.manifest(), self.root))
        self.assertNotIn(str(self.root), result)
        self.assertNotIn("safe candidate", result)
        self.assertNotIn("opt/joker-shield", result)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest")
    parser.add_argument("--root", default="/")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)
    if args.self_test:
        result = unittest.TextTestRunner().run(
            unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
        return 0 if result.wasSuccessful() else 1
    if not args.manifest:
        parser.error("--manifest required")
    try:
        report = attest(load_manifest(args.manifest), args.root)
    except OSError:
        parser.error("manifest could not be opened safely")
    except (UnicodeError, json.JSONDecodeError):
        parser.error("invalid manifest encoding or JSON")
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(report, sort_keys=True))
    return 0 if report["status"] == "match" else 1


if __name__ == "__main__":
    raise SystemExit(main())
