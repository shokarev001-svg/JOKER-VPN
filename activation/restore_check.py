"""Non-destructive restore rehearsal for an existing SHIELD SQLite backup."""
import argparse
import contextlib
import os
import stat
import re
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


def protected_path(path):
    path = Path(path).absolute()
    meta = path.lstat()
    if not stat.S_ISREG(meta.st_mode) or meta.st_mode & 0o077:
        raise ValueError("protected regular database required")
    return path


def revocation_state(db):
    columns = {row[1] for row in db.execute("PRAGMA table_info(revoked_tokens)")}
    if not {"token_hash", "revoked_at"} <= columns:
        raise ValueError("revocation schema missing")
    rows = db.execute("SELECT token_hash, revoked_at FROM revoked_tokens").fetchall()
    if any(not isinstance(owner, str) or not re.fullmatch(r"[0-9a-f]{64}", owner)
           or type(stamp) is not int or stamp < 0 for owner, stamp in rows):
        raise ValueError("invalid revocation records")
    if len(dict(rows)) != len(rows):
        raise ValueError("duplicate revocation records")
    if db.execute("SELECT 1 FROM revoked_tokens r JOIN members m USING(token_hash) LIMIT 1").fetchone():
        raise ValueError("revoked member still present")
    if db.execute("SELECT 1 FROM revoked_tokens r JOIN vpn_credentials v USING(token_hash) LIMIT 1").fetchone():
        raise ValueError("revoked credential still present")
    return dict(rows)


def recovery_state(db):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='membership_recovery_codes'").fetchone():
        return None
    columns = {row[1] for row in db.execute("PRAGMA table_info(membership_recovery_codes)")}
    if not {"code_hash", "owner"} <= columns:
        raise ValueError("recovery schema invalid")
    rows = db.execute("SELECT code_hash, owner FROM membership_recovery_codes").fetchall()
    if any(not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value)
           for row in rows for value in row):
        raise ValueError("invalid recovery records")
    if len(dict(rows)) != len(rows) or len({owner for _, owner in rows}) != len(rows):
        raise ValueError("duplicate recovery records")
    if db.execute("""SELECT 1 FROM membership_recovery_codes c
        LEFT JOIN members m ON c.owner=m.token_hash
        LEFT JOIN revoked_tokens r ON c.owner=r.token_hash
        WHERE m.token_hash IS NULL OR r.token_hash IS NOT NULL LIMIT 1""").fetchone():
        raise ValueError("recovery owner invalid")
    return dict(rows)


def security_state(db):
    return (
        revocation_state(db),
        dict(db.execute("SELECT token_hash, expires FROM members")),
        dict(db.execute("SELECT token_hash, uuid FROM vpn_credentials")),
        {key: (days, deadline, owner, redeemed) for key, days, deadline, owner, redeemed
         in db.execute("SELECT key_hash, days, redeem_before, owner, redeemed FROM vouchers")},
        # Preserve the five-key beta issuance counter and request journal, if present.
        (tuple(db.execute("SELECT * FROM beta_issuance ORDER BY 1").fetchall())
         if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='beta_issuance'").fetchone() else None),
        recovery_state(db),
    )


def compare_reference(candidate, reference_path):
    reference = protected_path(reference_path)
    with contextlib.closing(sqlite3.connect(reference.as_uri() + "?mode=ro", uri=True, timeout=5)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        if security_state(candidate) != security_state(db):
            raise ValueError("security state differs from trusted reference")


def verify_backup(path, reference=None):
    path = protected_path(path)
    if reference is not None and path.samefile(protected_path(reference)):
        raise ValueError("reference must be independent of candidate")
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
                # A legacy backup is still eligible for structural rehearsal only.
                # Production comparison always requires the newer revocation schema.
                if dst.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='revoked_tokens'").fetchone():
                    revocation_state(dst)
                    recovery_state(dst)
                if reference is not None:
                    compare_reference(dst, reference)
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
    parser.add_argument("--trusted-reference", type=Path, help="Independent current security-state snapshot; required for state comparison")
    args = parser.parse_args()
    try:
        verify_backup(args.backup, args.trusted_reference)
    except (OSError, sqlite3.Error, ValueError):
        print("RESTORE_DRILL_FAILED")
        return 1
    if args.trusted_reference is None:
        print("RESTORE_DRILL_OK (structural rehearsal only; revocation freshness unverified; live services unchanged)")
    else:
        print("RESTORE_STATE_MATCH (reference comparison only; not deployment authorization)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
