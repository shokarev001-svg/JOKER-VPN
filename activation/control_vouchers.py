"""Opt-in beta voucher issuance. No live deployment is authorized by this module."""
import contextlib
import hashlib
from pathlib import Path
import re
import secrets
import sqlite3
import time
from admin_audit import record_action

BETA_LIMIT = 5
BETA_DURATIONS = (1, 7, 30)
REQUEST = re.compile(r"[0-9a-f]{32}")


class BetaLimit(Exception):
    pass


class DuplicateRequest(Exception):
    pass


def issue_beta(path, request_id, days, clock=time.time):
    if not isinstance(request_id, str) or not REQUEST.fullmatch(request_id):
        raise ValueError("invalid request")
    if type(days) is not int or days not in BETA_DURATIONS:
        raise ValueError("invalid beta duration")
    now = int(clock())
    # mode=rw: never silently create a ledger or run Ledger migrations.
    uri = Path(path).absolute().as_uri() + "?mode=rw"
    with contextlib.closing(sqlite3.connect(uri, uri=True, timeout=3)) as db:
        with db:
            db.execute("BEGIN IMMEDIATE")
            # Verify expected existing schema before adding the dedicated journal.
            db.execute("SELECT key_hash, days, redeem_before, owner, redeemed FROM vouchers LIMIT 0")
            db.execute("SELECT token_hash, expires FROM members LIMIT 0")
            db.execute("CREATE TABLE IF NOT EXISTS beta_issuance (request_id TEXT PRIMARY KEY, key_hash TEXT NOT NULL UNIQUE, created INTEGER NOT NULL)")
            if db.execute("SELECT 1 FROM beta_issuance WHERE request_id=?", (request_id,)).fetchone():
                raise DuplicateRequest()
            if db.execute("SELECT COUNT(*) FROM beta_issuance").fetchone()[0] >= BETA_LIMIT:
                raise BetaLimit()
            key = "JOKER-" + secrets.token_hex(24).upper()
            digest = hashlib.sha256(key.encode("ascii")).hexdigest()
            db.execute("INSERT INTO vouchers (key_hash, days, redeem_before, owner, redeemed) VALUES (?, ?, ?, NULL, NULL)",
                       (digest, days, now + 7 * 86400))
            db.execute("INSERT INTO beta_issuance VALUES (?, ?, ?)", (request_id, digest, now))
            record_action(db, "BETA_KEY_ISSUED", now)
    return key


def beta_count(path):
    """Read-only lifetime issuance count; no voucher or owner identifiers returned."""
    uri = Path(path).absolute().as_uri() + "?mode=ro"
    with contextlib.closing(sqlite3.connect(uri, uri=True, timeout=1)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        db.execute("SELECT key_hash, days, redeem_before, owner, redeemed FROM vouchers LIMIT 0")
        db.execute("SELECT token_hash, expires FROM members LIMIT 0")
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='beta_issuance'").fetchone():
            return 0
        return db.execute("SELECT COUNT(*) FROM beta_issuance").fetchone()[0]
