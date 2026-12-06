"""Non-destructive restore rehearsal for an existing SHIELD SQLite backup."""
import argparse
import contextlib
import os
from pathlib import Path
import sqlite3
import tempfile
import time

from vpn_sync import SyncError, desired_users

REQUIRED = {
    "members": {"token_hash", "expires"},
    "vouchers": {"key_hash", "days", "redeem_before", "owner", "redeemed"},
    "vpn_credentials": {"token_hash", "uuid"},
}


def verify_backup(path):
    path = Path(path).resolve(strict=True)
    if not path.is_file() or path.stat().st_mode & 0o077:
        raise ValueError("backup is not a protected regular file")
    with tempfile.TemporaryDirectory(prefix="joker-restore-") as work:
        target = Path(work) / "restored.sqlite3"
        with contextlib.closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=5)) as src:
            with contextlib.closing(sqlite3.connect(target)) as dst:
                src.backup(dst, pages=128, sleep=0.1)
                if dst.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                    raise ValueError("integrity check failed")
                for table, columns in REQUIRED.items():
                    actual = {row[1] for row in dst.execute("PRAGMA table_info(" + table + ")")}
                    if not columns <= actual:
                        raise ValueError("missing required schema")
                if dst.execute("PRAGMA foreign_key_check").fetchone() is not None:
                    raise ValueError("foreign key check failed")
                # A physically intact SQLite file can still contain broken vouchers.
                # Validate both unused and redeemed keys before accepting a restore.
                bad_voucher = dst.execute("""
                    SELECT 1 FROM vouchers AS v
                    WHERE typeof(v.key_hash) != 'text'
                       OR length(v.key_hash) != 64
                       OR v.key_hash GLOB '*[^0-9a-f]*'
                       OR typeof(v.days) != 'integer'
                       OR v.days NOT BETWEEN 1 AND 365
                       OR typeof(v.redeem_before) != 'integer'
                       OR v.redeem_before <= 0
                       OR (v.owner IS NULL) != (v.redeemed IS NULL)
                       OR (v.owner IS NOT NULL AND (
                           typeof(v.redeemed) != 'integer'
                           OR v.redeemed < 0
                           OR v.redeemed >= v.redeem_before
                           OR NOT EXISTS (
                               SELECT 1 FROM members m WHERE m.token_hash = v.owner
                           )
                       ))
                    LIMIT 1
                """).fetchone()
                if bad_voucher is not None:
                    raise ValueError("unusable voucher records")
                # Use the live reconciler's read-only ledger parser on the disposable copy.
                try:
                    desired_users(target, int(time.time()))
                except (SyncError, ValueError, TypeError, AttributeError) as error:
                    raise ValueError("unusable subscription credentials") from error
                # Exercise a write and rollback only on the disposable restored copy.
                dst.execute("BEGIN IMMEDIATE")
                dst.execute("CREATE TABLE joker_restore_probe (ok INTEGER)")
                dst.execute("INSERT INTO joker_restore_probe VALUES (1)")
                if dst.execute("SELECT ok FROM joker_restore_probe").fetchone() != (1,):
                    raise ValueError("write check failed")
                dst.rollback()
                if dst.execute("SELECT 1 FROM sqlite_master WHERE name='joker_restore_probe'").fetchone() is not None:
                    raise ValueError("rollback failed")


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backup", type=Path)
    args = parser.parse_args()
    try:
        verify_backup(args.backup)
    except (OSError, sqlite3.Error, ValueError):
        print("RESTORE_DRILL_FAILED")
        return 1
    print("RESTORE_DRILL_OK (isolated copy; live services unchanged)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
