"""Conservative tracked-file guard. Never output matched secret values."""
import argparse
from pathlib import Path, PurePosixPath
import re
import subprocess

PRIVATE_SUFFIXES = {".jks", ".p12", ".pfx", ".keystore", ".key", ".sqlite", ".sqlite3", ".db", ".kdbx"}
PRIVATE_NAMES = {"id_rsa", "id_ed25519", "signing.properties", ".env"}
# Build the marker in parts so the scanner does not flag its own source.
PRIVATE_PEM = re.compile(rb"-----BEGIN (?:[A-Z0-9 ]+ )?" + b"PRIVATE KEY-----")


def risky_path(path):
    name = PurePosixPath(path).name.lower()
    return (name in PRIVATE_NAMES or (name.startswith(".env.") and name != ".env.example")
            or PurePosixPath(name).suffix in PRIVATE_SUFFIXES
            or any(name.endswith(s + extra) for s in (".sqlite", ".sqlite3", ".db")
                   for extra in ("-wal", "-shm", "-journal")))


def scan(root, paths):
    findings = []
    for path in paths:
        if risky_path(path):
            findings.append((path, "private-file-type"))
            continue
        file = root / path
        if file.is_symlink() or not file.is_file():
            continue
        # Chunked scan also covers large files and markers crossing boundaries.
        with file.open("rb") as source:
            tail = b""
            while chunk := source.read(65536):
                data = tail + chunk
                if PRIVATE_PEM.search(data):
                    findings.append((path, "private-key-marker"))
                    break
                tail = data[-256:]
    return findings


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("."))
    args = parser.parse_args()
    root = args.root.resolve()
    paths = subprocess.check_output(["git", "ls-files", "-z"], cwd=root).decode("utf-8", "surrogateescape").split("\0")
    findings = scan(root, [path for path in paths if path])
    for path, kind in findings:
        # repr escapes control characters in arbitrary repository paths.
        print(f"SECURITY_GATE {kind}: {path!r}")
    print(f"SECURITY_GATE findings={len(findings)} (tracked files only; not a full secret audit)")
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
