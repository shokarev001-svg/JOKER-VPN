"""Reachable Git history audit; reports counts only, never matched secret values."""
import argparse
from collections import Counter
import re
import subprocess
from pathlib import Path

from tracked_secret_gate import risky_path, PRIVATE_PEM

PATTERNS = {
    "private_key": PRIVATE_PEM,
    "github_token": re.compile(rb"(?<![A-Za-z0-9_])(?:gh[pousr]_" + rb"[A-Za-z0-9]{36,255}|github_pat_" + rb"[A-Za-z0-9_]{40,255})(?![A-Za-z0-9_])"),
    "aws_access_id": re.compile(rb"(?<![A-Z0-9])(?:AKIA|ASIA)" + rb"[A-Z0-9]{16}(?![A-Z0-9])"),
}
MAX_BLOB = 32 * 1024 * 1024


def classify(data):
    return {name for name, pattern in PATTERNS.items() if pattern.search(data)}


def git(root, *args):
    return subprocess.check_output(["git", *args], cwd=root)


def audit(root):
    paths = git(root, "log", "--all", "--format=", "--name-only", "-z").split(b"\0")
    risky = {path.strip(b"\n") for path in paths if risky_path(path.strip(b"\n").decode("utf-8", "surrogateescape"))}
    objects = git(root, "rev-list", "--objects", "--all", "--no-object-names")
    metadata = subprocess.check_output(
        ["git", "cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)"],
        input=objects, cwd=root)
    counts = Counter()
    scanned = skipped = 0
    with subprocess.Popen(["git", "cat-file", "--batch"], cwd=root,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as process:
        for line in metadata.splitlines():
            oid, kind, size = line.split()
            if kind != b"blob":
                continue
            if int(size) > MAX_BLOB:
                skipped += 1
                continue
            process.stdin.write(oid + b"\n")
            process.stdin.flush()
            header = process.stdout.readline().split()
            if len(header) != 3 or header[0] != oid or header[1] != b"blob" or header[2] != size:
                raise RuntimeError("unexpected git blob response")
            data = process.stdout.read(int(size))
            if len(data) != int(size) or process.stdout.read(1) != b"\n":
                raise RuntimeError("incomplete git blob response")
            scanned += 1
            counts.update(classify(data))
        process.stdin.close()
        if process.wait():
            raise RuntimeError("git object scan failed")
    return {"risky_historical_paths": len(risky), "blobs_scanned": scanned,
            "oversize_blobs_skipped": skipped, **{name: counts[name] for name in PATTERNS}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path("."))
    args = parser.parse_args()
    try:
        result = audit(args.root.resolve())
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError):
        print("HISTORY_AUDIT incomplete")
        return 2
    for name, value in result.items():
        print(f"HISTORY_AUDIT {name}={value}")
    print("HISTORY_AUDIT scope=reachable_fetched_refs; not forks, logs, artifacts or deleted/unreachable history")
    return int(any(result[k] for k in ("risky_historical_paths", "oversize_blobs_skipped", *PATTERNS)))


if __name__ == "__main__":
    raise SystemExit(main())
