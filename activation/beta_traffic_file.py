"""Private, bounded, atomic transfer of traffic counters to the local admin panel."""
import json
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
import time

from beta_traffic import MAX_COUNTER, identities, identity_binding
from control_vouchers import BETA_LIMIT
from vpn_sync import SyncError

MAX_AGE = 180
MAX_SIZE = 8192


def publish(path, report):
    path = Path(path)
    parent = path.parent
    meta = parent.lstat()
    if not stat.S_ISDIR(meta.st_mode) or meta.st_uid not in (0, os.geteuid()) or meta.st_mode & 0o022:
        raise ValueError("Trusted snapshot directory required")
    fd, tmp = tempfile.mkstemp(prefix=".beta-traffic-", dir=parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            # A dedicated setgid directory may share read access with the unprivileged panel.
            os.fchmod(stream.fileno(), 0o640)
            raw = json.dumps(report, separators=(",", ":")).encode("ascii")
            if len(raw) > MAX_SIZE:
                raise ValueError("Snapshot too large")
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def read_snapshot(path, database, now=None):
    if path is None or database is None:
        return None
    now = int(time.time() if now is None else now)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            meta = os.fstat(stream.fileno())
            if not stat.S_ISREG(meta.st_mode) or meta.st_uid not in (0, os.geteuid()) or meta.st_mode & 0o037:
                return None
            raw = stream.read(MAX_SIZE + 1)
        if len(raw) > MAX_SIZE:
            return None
        report = json.loads(raw)
        if type(report) is not dict or set(report) != {"sampled_at", "scope", "rows", "binding"}:
            return None
        at = report["sampled_at"]
        if type(at) is not int or not 0 <= now-at <= MAX_AGE:
            return None
        if report["scope"] != "current_xray_counters_not_lifetime":
            return None
        members = identities(database, now)
        if report["binding"] != identity_binding(members):
            return None
        rows = report["rows"]
        if type(rows) is not list or len(rows) != BETA_LIMIT:
            return None
        safe = {}
        for slot, row in enumerate(rows, 1):
            if type(row) is not dict or set(row) != {"slot", "state", "uplink_bytes", "downlink_bytes"}:
                return None
            if type(row["slot"]) is not int or row["slot"] != slot:
                return None
            up, down = row["uplink_bytes"], row["downlink_bytes"]
            if row["state"] == "UNAVAILABLE" and up is None and down is None:
                continue
            if row["state"] != "COUNTERS_AVAILABLE" or slot not in members:
                return None
            if any(type(n) is not int or not 0 <= n <= MAX_COUNTER for n in (up, down)):
                return None
            safe[slot] = (up, down)
        return {"age": now-at, "counters": safe}
    except (OSError, sqlite3.Error, ValueError, TypeError, SyncError):
        return None


def render_counter(snapshot, slot):
    if snapshot is None or slot not in snapshot["counters"]:
        return "<p>Трафик: нет свежих данных.</p>"
    up, down = snapshot["counters"][slot]
    return (f"<p>Принято: {down / 1048576:.2f} МиБ · Отправлено: {up / 1048576:.2f} МиБ</p>"
            f"<p>Возраст измерения: {snapshot['age']} с. (текущие счётчики Xray)</p>")
