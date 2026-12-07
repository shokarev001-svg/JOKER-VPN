"""Register a previously issued seven-day voucher for beta monitoring without extending it."""
import argparse
import contextlib
import getpass
import hashlib
from pathlib import Path
import re
import secrets
import sqlite3
import time

from control_vouchers import BETA_LIMIT

KEY = re.compile(r"JOKER-[A-F0-9]{48}")


def enroll(path, key, now=None):
    if not isinstance(key, str) or not KEY.fullmatch(key):
        raise ValueError("Invalid voucher format")
    digest = hashlib.sha256(key.encode("ascii")).hexdigest()
    now = int(time.time() if now is None else now)
    uri = Path(path).absolute().as_uri() + "?mode=rw"
    with contextlib.closing(sqlite3.connect(uri, uri=True, timeout=3)) as db:
        with db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT days, redeem_before, owner, redeemed FROM vouchers WHERE key_hash=?", (digest,)).fetchone()
            if row is None or row[0] != 7:
                raise ValueError("Expected existing seven-day voucher")
            if row[2] is None:
                if row[1] <= now or row[3] is not None:
                    raise ValueError("Invitation is expired or invalid")
            elif row[3] is None or not db.execute(
                "SELECT 1 FROM members WHERE token_hash=? AND expires>? AND NOT EXISTS (SELECT 1 FROM revoked_tokens WHERE token_hash=?)",
                (row[2], now, row[2])).fetchone():
                raise ValueError("Subscription is not active")
            db.execute("CREATE TABLE IF NOT EXISTS beta_issuance (request_id TEXT PRIMARY KEY, key_hash TEXT NOT NULL UNIQUE, created INTEGER NOT NULL)")
            existing = db.execute("SELECT rowid FROM beta_issuance WHERE key_hash=?", (digest,)).fetchone()
            if existing:
                return db.execute("SELECT COUNT(*) FROM beta_issuance WHERE rowid<=?", (existing[0],)).fetchone()[0]
            count = db.execute("SELECT COUNT(*) FROM beta_issuance").fetchone()[0]
            if count >= BETA_LIMIT:
                raise ValueError("Five-slot limit reached")
            # Keep slot order stable even if the system clock moves backwards.
            previous = db.execute("SELECT MAX(created) FROM beta_issuance").fetchone()[0]
            if previous is not None and previous > now:
                raise ValueError("Clock moved backwards")
            db.execute("INSERT INTO beta_issuance VALUES (?, ?, ?)", (secrets.token_hex(16), digest, now))
            return count + 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", default="/var/lib/joker-activation/ledger.sqlite3")
    args = parser.parse_args()
    try:
        # Never accept secrets as command-line arguments or echo them.
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            key = getpass.getpass("Existing beta key (hidden): ").strip()
        slot = enroll(args.database, key)
        print(f"BETA_SLOT_REGISTERED={slot:03d}")
    except (OSError, EOFError, ValueError, sqlite3.Error, getpass.GetPassWarning):
        print("BETA_REGISTRATION_FAILED")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
