"""Authenticated ledger checkpoint, no automatic restore or remote storage."""
import argparse
import contextlib
import hashlib
import hmac
import json
import os
from pathlib import Path
import sqlite3
import stat

from restore_check import protected_path, security_state

SCHEMA = 1
MAX_CHECKPOINT = 4096


def read_private(path, maximum):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        meta = os.fstat(fd)
        if not stat.S_ISREG(meta.st_mode) or meta.st_mode & 0o077:
            raise ValueError("private regular file required")
        data = os.read(fd, maximum + 1)
        if not data or len(data) > maximum:
            raise ValueError("invalid private file size")
        return data
    finally:
        os.close(fd)


def state_digest(path):
    path = protected_path(path)
    with contextlib.closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=5)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        state = security_state(db)
        canonical = json.dumps(state, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
        return hashlib.sha256(canonical).hexdigest()


def encode(payload):
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("ascii")


def validate_sequence(sequence):
    if type(sequence) is not int or not 1 <= sequence <= 2**63-1:
        raise ValueError("invalid checkpoint sequence")


def make_checkpoint(database, key, sequence):
    if len(key) != 32:
        raise ValueError("checkpoint key must contain exactly 32 random bytes")
    validate_sequence(sequence)
    payload = {"schema": SCHEMA, "sequence": sequence, "state_sha256": state_digest(database)}
    return {**payload, "mac": hmac.new(key, b"joker-checkpoint-v1:" + encode(payload), hashlib.sha256).hexdigest()}


def verify_checkpoint(database, key, checkpoint, expected_sequence):
    validate_sequence(expected_sequence)
    if type(checkpoint) is not dict or set(checkpoint) != {"schema", "sequence", "state_sha256", "mac"}:
        raise ValueError("invalid checkpoint")
    if type(checkpoint["schema"]) is not int or checkpoint["schema"] != SCHEMA:
        raise ValueError("invalid checkpoint schema")
    validate_sequence(checkpoint["sequence"])
    if checkpoint["sequence"] != expected_sequence:
        raise ValueError("checkpoint sequence mismatch")
    expected = make_checkpoint(database, key, expected_sequence)
    for field in ("state_sha256", "mac"):
        value = checkpoint[field]
        if not isinstance(value, str) or len(value) != 64 or not value.isascii():
            raise ValueError("invalid checkpoint value")
        if not hmac.compare_digest(value, expected[field]):
            raise ValueError("checkpoint authentication or state mismatch")


def write_new(path, checkpoint):
    path = Path(path)
    meta = path.parent.lstat()
    if not stat.S_ISDIR(meta.st_mode) or meta.st_mode & 0o077:
        raise ValueError("private checkpoint directory required")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as output:
            output.write(encode(checkpoint) + b"\n")
            output.flush()
            os.fsync(output.fileno())
    except Exception:
        path.unlink(missing_ok=True)
        raise
    directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("create", "verify"))
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--key-file", type=Path, required=True)
    parser.add_argument("--checkpoint", type=Path, required=True)
    parser.add_argument("--sequence", type=int, required=True, help="Trusted externally recorded sequence; do not infer from candidate")
    args = parser.parse_args()
    try:
        key = read_private(args.key_file, 32)
        if args.mode == "create":
            write_new(args.checkpoint, make_checkpoint(args.database, key, args.sequence))
        else:
            verify_checkpoint(args.database, key, json.loads(read_private(args.checkpoint, MAX_CHECKPOINT)), args.sequence)
    except (OSError, sqlite3.Error, ValueError, TypeError):
        print("CHECKPOINT_REJECTED")
        return 1
    print("CHECKPOINT_CREATED" if args.mode == "create" else "CHECKPOINT_MATCH (not restore authorization)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
