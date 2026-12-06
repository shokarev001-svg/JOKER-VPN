"""Isolated support inbox prototype. Loopback only; not a public API."""
import argparse
import contextlib
import hashlib
import json
import re
import os
from pathlib import Path
import secrets
import sqlite3
import time
from admin_audit import record_action
from http.server import BaseHTTPRequestHandler, HTTPServer

FIELDS = {"app_version_code", "android_api", "problem", "profile_present",
          "service_running", "local_check"}
PROBLEMS = {"CONNECTION", "SPEED", "SUBSCRIPTION", "OTHER"}
CHECKS = {"DISCONNECTED", "RUNNING", "TESTING", "TEST_FINISHED"}
MAX_BODY = 1024
REPLIES = {'CHECK_SUBSCRIPTION', 'CHECK_CONNECTION', 'INVESTIGATING', 'RETRY_TEST'}
TOKEN = re.compile(r'[0-9a-f]{64}')


def active_owner(path, authorization, now):
    if not isinstance(authorization, str) or not authorization.startswith('Bearer '):
        return None
    token = authorization[7:]
    if not TOKEN.fullmatch(token):
        return None
    digest = hashlib.sha256(token.encode('ascii')).hexdigest()
    uri = Path(path).absolute().as_uri() + '?mode=ro'
    with contextlib.closing(sqlite3.connect(uri, uri=True, timeout=1)) as db:
        db.execute('PRAGMA query_only=ON')
        row = db.execute('SELECT 1 FROM members WHERE token_hash=? AND expires>? '
                         'AND NOT EXISTS (SELECT 1 FROM revoked_tokens WHERE token_hash=?)',
                         (digest, now, digest)).fetchone()
    if row is None:
        return None
    # Domain-separated pseudonym; never store the token or activation ledger hash.
    return hashlib.sha256(b'joker-support-v1:' + token.encode('ascii')).hexdigest()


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
            db.execute('CREATE TABLE IF NOT EXISTS ticket_owners (ticket TEXT PRIMARY KEY, owner TEXT NOT NULL, created INTEGER NOT NULL)')
            db.execute('CREATE INDEX IF NOT EXISTS support_owner_time ON ticket_owners(owner, created)')
            db.execute('CREATE TABLE IF NOT EXISTS ticket_replies (ticket TEXT PRIMARY KEY, code TEXT NOT NULL)')

    @contextlib.contextmanager
    def connect(self):
        with contextlib.closing(sqlite3.connect(self.path, timeout=3)) as db:
            with db:
                yield db

    def submit(self, report, owner=None):
        report = validate_report(report)
        now = int(self.clock())
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT COUNT(*) FROM tickets WHERE created > ?", (now - 3600,)).fetchone()[0] >= self.hourly_limit:
                raise InboxFull()
            if owner is not None and db.execute(
                "SELECT COUNT(*) FROM ticket_owners WHERE owner=? AND created>?",
                (owner, now - 3600)).fetchone()[0] >= 3:
                raise InboxFull()
            if db.execute("SELECT COUNT(*) FROM tickets").fetchone()[0] >= self.capacity:
                raise InboxFull()
            ticket = secrets.token_hex(12)
            db.execute("INSERT INTO tickets VALUES (?, ?, 'new', ?)",
                       (ticket, now, json.dumps(report, sort_keys=True)))
            if owner is not None:
                db.execute("INSERT INTO ticket_owners VALUES (?, ?, ?)", (ticket, owner, now))
        return ticket

    def recent(self, limit=50):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("invalid limit")
        with self.connect() as db:
            rows = db.execute("SELECT id, created, status, report FROM tickets ORDER BY created DESC, id LIMIT ?", (limit,)).fetchall()
        return [dict(id=i, created=t, status=s, report=json.loads(r)) for i, t, s, r in rows]

    def ticket_status(self, ticket, owner):
        if not isinstance(ticket, str) or not re.fullmatch(r"[0-9a-f]{24}", ticket):
            raise ValueError("invalid ticket")
        with self.connect() as db:
            row = db.execute(
                "SELECT t.status FROM tickets t JOIN ticket_owners o ON o.ticket=t.id "
                "WHERE t.id=? AND o.owner=?", (ticket, owner)).fetchone()
        return row[0] if row else None

    def set_reply(self, ticket, code):
        if not isinstance(ticket, str) or not re.fullmatch(r"[0-9a-f]{24}", ticket) or code not in REPLIES:
            raise ValueError("invalid reply")
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM tickets t JOIN ticket_owners o ON o.ticket=t.id WHERE t.id=? AND t.status='new'", (ticket,)).fetchone() is None:
                return False
            db.execute("INSERT INTO ticket_replies VALUES (?,?) ON CONFLICT(ticket) DO UPDATE SET code=excluded.code", (ticket, code))
            record_action(db, "SUPPORT_REPLY", int(self.clock()))
            return True

    def ticket_reply(self, ticket, owner):
        with self.connect() as db:
            row = db.execute("SELECT r.code FROM ticket_replies r JOIN ticket_owners o ON o.ticket=r.ticket WHERE r.ticket=? AND o.owner=?", (ticket, owner)).fetchone()
        return row[0] if row and row[0] in REPLIES else None

    def resolve(self, ticket):
        with self.connect() as db:
            changed = db.execute("UPDATE tickets SET status='resolved' WHERE id=? AND status='new'", (ticket,)).rowcount == 1
            if changed:
                record_action(db, "TICKET_RESOLVED", int(self.clock()))
            return changed


def handler(inbox, ledger_path=None):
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
            if self.path not in ("/v1/support", "/v1/support/status") or (self.path == "/v1/support/status" and ledger_path is None):
                return self.reply(404, {"error": "not_found"})
            try:
                owner = None
                if ledger_path is not None:
                    auth = self.headers.get_all("Authorization", [])
                    owner = active_owner(ledger_path, auth[0] if len(auth) == 1 else None, int(inbox.clock()))
                    if owner is None:
                        return self.reply(401, {"error": "support_auth_required"})
                if self.headers.get("Transfer-Encoding") or self.headers.get_content_type() != "application/json":
                    raise ValueError()
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= MAX_BODY:
                    raise ValueError()
                report = json.loads(self.rfile.read(size))
                if self.path == "/v1/support/status":
                    if type(report) is not dict or set(report) != {"ticket"}:
                        raise ValueError()
                    status = inbox.ticket_status(report["ticket"], owner)
                    if status is None:
                        return self.reply(404, {"error": "not_found"})
                    response = {"ticket": report["ticket"], "status": status}
                    code = inbox.ticket_reply(report["ticket"], owner)
                    if code is not None:
                        response["reply"] = code
                    return self.reply(200, response)
                ticket = inbox.submit(report, owner)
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
    serve = sub.add_parser("serve")
    serve.add_argument("--ledger", type=Path, help="Require active membership; local testing only")
    listing = sub.add_parser("list")
    listing.add_argument("--limit", type=int, default=50)
    resolve = sub.add_parser("resolve")
    resolve.add_argument("ticket")
    args = parser.parse_args()
    try:
        inbox = Inbox(args.database)
        if args.action == "serve":
            with HTTPServer(("127.0.0.1", 8090), handler(inbox, args.ledger)) as server:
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
