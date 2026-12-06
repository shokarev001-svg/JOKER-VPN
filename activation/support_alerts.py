"""Local incident notification journal; no external delivery or auto-repair."""
import argparse
import contextlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import time

from support_incidents import LABELS, THRESHOLD, read_summary

MAX_EVENTS = 200
REPEAT_SECONDS = 3600


class AlertJournal:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.path.parent.is_symlink() or self.path.parent.stat().st_mode & 0o077:
            raise PermissionError("private alert directory required")
        fd = os.open(self.path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            meta = os.fstat(fd)
            if not stat.S_ISREG(meta.st_mode) or meta.st_mode & 0o077:
                raise PermissionError("private alert file required")
        finally:
            os.close(fd)
        with self.connect() as db:
            db.execute("CREATE TABLE IF NOT EXISTS alert_state (category TEXT PRIMARY KEY, active INTEGER NOT NULL, last_alert INTEGER NOT NULL, observed INTEGER NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS alert_events (id INTEGER PRIMARY KEY, category TEXT NOT NULL, kind TEXT NOT NULL, created INTEGER NOT NULL, affected INTEGER NOT NULL)")

    @contextlib.contextmanager
    def connect(self):
        with contextlib.closing(sqlite3.connect(self.path, timeout=3)) as db:
            with db:
                yield db

    def observe(self, summary, now):
        counts = summary.get("counts")
        if type(counts) is not dict or set(counts) != set(LABELS) or any(
            type(n) is not int or not 0 <= n <= 1000 for n in counts.values()
        ):
            raise ValueError("invalid incident counts")
        events = []
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            for category in LABELS:
                count = counts[category]
                active = count >= THRESHOLD
                row = db.execute("SELECT active,last_alert,observed FROM alert_state WHERE category=?", (category,)).fetchone()
                previous, last, observed = row if row else (0, 0, -1)
                if now < observed:
                    raise ValueError("clock moved backwards")
                kind = None
                if active and not previous:
                    kind = "possible_incident"
                elif active and now - last >= REPEAT_SECONDS:
                    kind = "still_reported"
                elif not active and previous:
                    kind = "below_threshold"
                if kind:
                    events.append(dict(category=category, kind=kind, created=now, affected=count))
                    db.execute("INSERT INTO alert_events(category,kind,created,affected) VALUES (?,?,?,?)",
                               (category,kind,now,count))
                    last = now
                db.execute("INSERT INTO alert_state VALUES (?,?,?,?) ON CONFLICT(category) DO UPDATE SET active=excluded.active,last_alert=excluded.last_alert,observed=excluded.observed",
                           (category,int(active),last,now))
            db.execute("DELETE FROM alert_events WHERE id NOT IN (SELECT id FROM alert_events ORDER BY id DESC LIMIT ?)", (MAX_EVENTS,))
        return events


def read_events(path, limit=20):
    if type(limit) is not int or not 1 <= limit <= MAX_EVENTS:
        raise ValueError("invalid limit")
    uri = Path(path).absolute().as_uri() + "?mode=ro"
    with contextlib.closing(sqlite3.connect(uri, uri=True, timeout=1)) as db:
        db.execute("PRAGMA query_only=ON")
        rows = db.execute("SELECT category,kind,created,affected FROM alert_events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(category=c,kind=k,created=t,affected=n) for c,k,t,n in rows
            if c in LABELS and k in ("possible_incident","still_reported","below_threshold")]


def scan(inbox_path, alert_path, now=None):
    now = int(time.time() if now is None else now)
    # A missing or unreadable inbox must never clear a previous incident.
    summary = read_summary(inbox_path, now)
    return AlertJournal(alert_path).observe(summary, now)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inbox", type=Path, default=Path("/var/lib/joker-support/inbox.sqlite3"))
    parser.add_argument("--journal", type=Path, default=Path("/var/lib/joker-alerts/events.sqlite3"))
    args = parser.parse_args()
    try:
        for event in scan(args.inbox, args.journal):
            print(json.dumps(event, sort_keys=True))
    except (OSError, sqlite3.Error, ValueError):
        print("ALERT_SCAN_UNAVAILABLE")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
