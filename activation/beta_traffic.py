"""Read-only local beta traffic probe. No counter resets, IPs or destination logs."""
import argparse
import contextlib
import json
import hashlib
from pathlib import Path
import sqlite3
import time

from control_vouchers import BETA_LIMIT
from vpn_sync import Xray, SyncError, email_for

MAX_COUNTER = (1 << 63) - 1


def identities(database, now):
    uri = Path(database).absolute().as_uri() + "?mode=ro"
    with contextlib.closing(sqlite3.connect(uri, uri=True, timeout=1)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='beta_issuance'").fetchone():
            return {}
        rows = db.execute("""
            SELECT m.expires, v.owner, c.uuid,
                   EXISTS(SELECT 1 FROM revoked_tokens r WHERE r.token_hash=v.owner)
            FROM beta_issuance b
            LEFT JOIN vouchers v ON v.key_hash=b.key_hash
            LEFT JOIN members m ON m.token_hash=v.owner
            LEFT JOIN vpn_credentials c ON c.token_hash=v.owner
            ORDER BY b.created, b.rowid LIMIT ?
        """, (BETA_LIMIT + 1,)).fetchall()
        if len(rows) > BETA_LIMIT:
            raise SyncError("Unexpected beta slot count")
        return {slot: email_for(identity)
                for slot, (expires, owner, identity, revoked) in enumerate(rows, 1)
                if type(expires) is int and expires > now and owner and identity and not revoked}


def parse_counters(raw, email):
    """Missing, malformed or duplicate counters are unknown, not zero."""
    data = json.loads(raw)
    if type(data) is not dict or set(data) - {"stat"}:
        raise ValueError("Invalid stats response")
    items = data.get("stat", [])
    if type(items) is not list:
        raise ValueError("Invalid stats list")
    names = {f"user>>>{email}>>>traffic>>>{direction}": direction
             for direction in ("uplink", "downlink")}
    counters = {}
    for item in items:
        if type(item) is not dict or item.get("name") not in names:
            raise ValueError("Unexpected stats record")
        direction = names[item["name"]]
        value = item.get("value", 0)  # protobuf JSON can omit a zero scalar
        if type(value) is str and len(value) <= 19 and value.isascii() and value.isdecimal():
            value = int(value)
        if direction in counters or type(value) is not int or not 0 <= value <= MAX_COUNTER:
            raise ValueError("Invalid counter")
        counters[direction] = value
    return counters if len(counters) == 2 else None


def identity_binding(members):
    return hashlib.sha256(json.dumps(members, sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()


def snapshot(database, xray, clock=time.time, include_binding=False):
    now = int(clock())
    members = identities(database, now)
    rows = []
    cache = {}
    for slot in range(1, BETA_LIMIT + 1):
        email = members.get(slot)
        row = {"slot": slot, "state": "UNAVAILABLE", "uplink_bytes": None, "downlink_bytes": None}
        if email:
            if email not in cache:
                try:
                    raw = xray.api("statsquery", ["-pattern=user>>>" + email + ">>>traffic>>>"])
                    cache[email] = parse_counters(raw, email)
                except (SyncError, ValueError, TypeError):
                    cache[email] = None
            counters = cache[email]
            if counters is not None:
                row.update(state="COUNTERS_AVAILABLE", uplink_bytes=counters["uplink"],
                           downlink_bytes=counters["downlink"])
        rows.append(row)
    # Reject a snapshot if membership/identity changed while reading counters.
    if identities(database, int(clock())) != members:
        raise SyncError("Membership changed during snapshot")
    result = {"sampled_at": now, "scope": "current_xray_counters_not_lifetime",
              "rows": rows}
    if include_binding:
        result["binding"] = identity_binding(members)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", default="/var/lib/joker-activation/ledger.sqlite3")
    parser.add_argument("--snapshot-file", type=Path, help="Optional protected atomic snapshot for local panel")
    args = parser.parse_args()
    try:
        if args.snapshot_file:
            from beta_traffic_file import publish
            publish(args.snapshot_file, snapshot(args.database, Xray(), include_binding=True))
            print('{"state":"PUBLISHED"}')
        else:
            print(json.dumps(snapshot(args.database, Xray())))
    except (OSError, sqlite3.Error, ValueError, TypeError, SyncError):
        print('{"state":"UNAVAILABLE"}')
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
