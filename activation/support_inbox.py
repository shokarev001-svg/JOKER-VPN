"""Isolated support inbox prototype. Loopback only; not a public API."""
import argparse
import contextlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

FIELDS = {"app_version_code", "android_api", "problem", "profile_present",
          "service_running", "local_check"}
PROBLEMS = {"CONNECTION", "SPEED", "SUBSCRIPTION", "OTHER"}
CHECKS = {"DISCONNECTED", "RUNNING", "TESTING", "TEST_FINISHED"}
MAX_BODY = 1024


def validate_report(report):
    if type(report) is not dict or set(report) != FIELDS:
        raise ValueError("invalid report")
    if type(report["app_version_code"]) is not int or not 1 <= report["app_version_code"] <= 2147483647:
        raise ValueError("invalid version")
    if type(report["android_api"]) is not int or not 1 <= report["android_api"] <= 1000:
        raise ValueError("invalid android api")
    for field in ("profile_present", "service_running"):
        if type(report[field]) is not bool:
            raise ValueError("invalid boolean")
    for field, allowed in (("problem", PROBLEMS), ("local_check", CHECKS)):
        if type(report[field]) is not str or report[field] not in allowed:
            raise ValueError("invalid enum")
    return report


class InboxFull(Exception):
    pass


class Inbox:
    def __init__(self, path, clock=time.time, hourly_limit=30, capacity=1000):
        self.path = Path(path)
        self.clock, self.hourly_limit, self.capacity = clock, hourly_limit, capacity
        if hourly_limit < 1 or capacity < 1:
            raise ValueError("invalid limits")
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.path.parent.is_symlink() or self.path.parent.stat().st_mode & 0o077:
            raise PermissionError("private inbox directory required")
        fd = os.open(self.path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            if os.fstat(fd).st_mode & 0o077:
                raise PermissionError("private inbox file required")
        finally:
            os.close(fd)
        with self.connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS tickets (
                id TEXT PRIMARY KEY, created INTEGER NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('new','resolved')),
                report TEXT NOT NULL)""")

    @contextlib.contextmanager
    def connect(self):
        with contextlib.closing(sqlite3.connect(self.path, timeout=3)) as db:
            with db:
                yield db

    def submit(self, report):
        report = validate_report(report)
        now = int(self.clock())
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT COUNT(*) FROM tickets WHERE created > ?", (now - 3600,)).fetchone()[0] >= self.hourly_limit:
                raise InboxFull()
            if db.execute("SELECT COUNT(*) FROM tickets").fetchone()[0] >= self.capacity:
                raise InboxFull()
            ticket = secrets.token_hex(12)
            db.execute("INSERT INTO tickets VALUES (?, ?, 'new', ?)",
                       (ticket, now, json.dumps(report, sort_keys=True)))
        return ticket

    def recent(self, limit=50):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("invalid limit")
        with self.connect() as db:
            rows = db.execute("SELECT id, created, status, report FROM tickets ORDER BY created DESC, id LIMIT ?", (limit,)).fetchall()
        return [dict(id=i, created=t, status=s, report=json.loads(r)) for i, t, s, r in rows]

    def resolve(self, ticket):
        with self.connect() as db:
            return db.execute("UPDATE tickets SET status='resolved' WHERE id=? AND status='new'", (ticket,)).rowcount == 1


def handler(inbox):
    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(5)

        def log_message(self, *_):
            pass

        def reply(self, status, payload):
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            if self.path != "/v1/support":
                return self.reply(404, {"error": "not_found"})
            try:
                if self.headers.get("Transfer-Encoding") or self.headers.get_content_type() != "application/json":
                    raise ValueError()
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= MAX_BODY:
                    raise ValueError()
                report = json.loads(self.rfile.read(size))
                ticket = inbox.submit(report)
            except (ValueError, UnicodeError, OSError):
                return self.reply(400, {"error": "invalid_report"})
            except InboxFull:
                return self.reply(429, {"error": "inbox_limit"})
            except sqlite3.Error:
                return self.reply(503, {"error": "unavailable"})
            return self.reply(201, {"ticket": ticket, "status": "new"})

        def do_GET(self):
            self.reply(404, {"error": "not_found"})
    return Handler


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, default=Path("/var/lib/joker-support/inbox.sqlite3"))
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("serve")
    listing = sub.add_parser("list")
    listing.add_argument("--limit", type=int, default=50)
    resolve = sub.add_parser("resolve")
    resolve.add_argument("ticket")
    args = parser.parse_args()
    try:
        inbox = Inbox(args.database)
        if args.action == "serve":
            with HTTPServer(("127.0.0.1", 8090), handler(inbox)) as server:
                server.serve_forever()
        elif args.action == "list":
            print(json.dumps(inbox.recent(args.limit), ensure_ascii=True))
        else:
            return 0 if inbox.resolve(args.ticket) else 1
    except (OSError, sqlite3.Error, ValueError):
        print("SUPPORT_FAILED")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
