"""Local-only JOKER administrative web interface. Use over an SSH tunnel only."""
import argparse
import base64
import binascii
import datetime
import hmac
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import time
from collections import deque
from urllib.parse import parse_qs

from support_inbox import Inbox, REPLIES
from admin_audit import render_audit
from control_status import render_status
from beta_member_status import render_beta_members
from support_incidents import render_incidents
from control_vouchers import issue_beta, beta_count, BETA_LIMIT, BetaLimit, DuplicateRequest

PASSWORD = re.compile(r"[0-9a-f]{48,128}")
TICKET = re.compile(r"[0-9a-f]{24}")
PROBLEM_NAMES = {"CONNECTION": "Подключение", "SPEED": "Скорость",
                 "SUBSCRIPTION": "Подписка", "OTHER": "Другое"}


def load_password(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
            raise PermissionError("private regular password file required")
        value = os.read(fd, 256).decode("ascii").strip()
        if not PASSWORD.fullmatch(value):
            raise ValueError("invalid admin password")
        return value
    finally:
        os.close(fd)


def render(inbox, csrf, ledger_path=None, health_path=None, enable_beta=False, traffic_path=None):
    with inbox.connect() as db:
        counts = dict(db.execute("SELECT status, COUNT(*) FROM tickets GROUP BY status"))
    tickets = inbox.recent(100)
    cards = []
    for row in tickets:
        report = row["report"]
        ticket = escape(row["id"])
        created = datetime.datetime.fromtimestamp(row["created"], datetime.timezone.utc)
        kind = escape(PROBLEM_NAMES.get(report["problem"], report["problem"]))
        status = "Новое" if row["status"] == "new" else "Решено"
        action = ""
        if row["status"] == "new":
            action = ('<form method="post" action="/resolve">'
                      f'<input type="hidden" name="csrf" value="{escape(csrf)}">'
                      f'<input type="hidden" name="ticket" value="{ticket}">'
                      '<button type="submit">Отметить решённым</button></form>')
        if row["status"] == "new":
            with inbox.connect() as db:
                owned = db.execute("SELECT 1 FROM ticket_owners WHERE ticket=?", (row["id"],)).fetchone()
                previous = db.execute("SELECT code FROM ticket_replies WHERE ticket=?", (row["id"],)).fetchone()
            if owned:
                labels = {"CHECK_SUBSCRIPTION": "Проверьте подписку", "CHECK_CONNECTION": "Проверьте соединение",
                          "INVESTIGATING": "Разбираемся с проблемой", "RETRY_TEST": "Повторите тест соединения"}
                options = "".join(f'<option value="{code}">{label}</option>' for code,label in labels.items())
                prior = labels.get(previous[0], "") if previous else ""
                action += (f'<p>Последний ответ: {escape(prior) or "нет"}</p>'
                           '<form method="post" action="/reply">'
                           f'<input type="hidden" name="csrf" value="{escape(csrf)}">'
                           f'<input type="hidden" name="ticket" value="{ticket}">'
                           f'<select name="code">{options}</select><button>Отправить ответ</button></form>')
        details = escape(
            f'APK: {report["app_version_code"]} · Android API: {report["android_api"]}\n'
            f'Профиль: {report["profile_present"]} · Сервис: {report["service_running"]}\n'
            f'Локальная проверка: {report["local_check"]}')
        cards.append(f'<article><h2>{kind} · {status}</h2><p>{ticket}</p>'
                     f'<p>{created:%Y-%m-%d %H:%M} UTC</p><pre>{details}</pre>{action}</article>')
    rows = "".join(cards) or "<p>Обращений пока нет.</p>"
    issue_form = ""
    if enable_beta and ledger_path is not None:
        issued = beta_count(ledger_path)
        request_id = secrets.token_hex(16)
        disabled = " disabled" if issued >= BETA_LIMIT else ""
        issue_form = (f'<article><h2>Бета-ключи (до {BETA_LIMIT})</h2><p>Выдано: {issued} из {BETA_LIMIT}. Осталось: {max(0, BETA_LIMIT-issued)}.</p><form method="post" action="/issue">'
                      f'<input type="hidden" name="csrf" value="{escape(csrf)}">'
                      f'<input type="hidden" name="request_id" value="{request_id}">'
                      '<label>Срок <select name="days"><option value="1">1 день</option>'
                      '<option value="7">7 дней</option><option value="30" selected>30 дней</option></select></label>'
                      f'<p>Ключ будет показан один раз. Передайте его участнику лично в течение 7 дней.</p><button{disabled}>Создать один ключ</button></form></article>')
    return f"""<!doctype html><html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>JOKER CONTROL CENTER</title><style>
*{{box-sizing:border-box}}body{{margin:0;background:#111;color:#eee;font:16px system-ui}}
main{{max-width:760px;margin:auto;padding:20px}}h1{{color:#e6c46a;font-size:25px}}
h2{{font-size:18px;color:#e6c46a}}section{{display:flex;gap:12px;flex-wrap:wrap}}
article,.stat{{background:#1d1d1d;border:1px solid #554829;border-radius:12px;padding:16px;margin:12px 0}}
.stat{{flex:1;min-width:120px}}strong{{display:block;font-size:28px}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;font:14px system-ui}}p{{overflow-wrap:anywhere}}
button,a{{display:inline-block;background:#dfbd65;color:#16130c;font:inherit;border:0;border-radius:8px;padding:12px;text-decoration:none}}
</style></head><body><main><h1>JOKER CONTROL CENTER</h1>
<p>Локальная административная панель</p>
{render_status(ledger_path, health_path)}
{issue_form}
{render_beta_members(ledger_path, traffic_path=traffic_path) if enable_beta else ''}
{render_incidents(inbox)}
{render_audit(inbox.path, ledger_path)}
<section><div class="stat">Новые<strong>{counts.get("new",0)}</strong></div>
<div class="stat">Решены<strong>{counts.get("resolved",0)}</strong></div></section>
<a href="/">Обновить</a><p>Последние {len(tickets)} обращений (не более 100).</p>
{rows}</main></body></html>"""


class AuthGuard:
    """Process-local global cooldown for the loopback-only single-threaded panel."""
    LIMIT = 5
    WINDOW = 60

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.failures = deque()
        self.blocked_until = 0

    def remaining(self):
        now = self.clock()
        return max(0, int(self.blocked_until - now + 0.999)) if now < self.blocked_until else 0

    def failed(self):
        now = self.clock()
        while self.failures and self.failures[0] <= now - self.WINDOW:
            self.failures.popleft()
        self.failures.append(now)
        if len(self.failures) >= self.LIMIT:
            self.blocked_until = now + self.WINDOW
            self.failures.clear()

    def success(self):
        self.failures.clear()


def valid_csrf(expected, received):
    return isinstance(received,str) and bool(re.fullmatch(r"[a-f0-9]{64}",received)) and hmac.compare_digest(expected,received)


def handler(inbox, password, ledger_path=None, health_path=None, enable_beta=False, clock=time.monotonic, traffic_path=None):
    expected = ("admin:" + password).encode("ascii")
    csrf = secrets.token_hex(32)
    guard = AuthGuard(clock)

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(5)

        def log_message(self, *_):
            pass

        def respond(self, code, body="", extra=()):
            data = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
            for key, value in extra:
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def allowed(self):
            host = f"127.0.0.1:{self.server.server_port}"
            if self.headers.get_all("Host", []) != [host]:
                self.respond(400, "Invalid host")
                return False
            remaining = guard.remaining()
            if remaining:
                self.respond(429, "Authentication temporarily limited", [("Retry-After",str(remaining))])
                return False
            headers = self.headers.get_all("Authorization", [])
            # A normal first browser challenge does not count as a failed password.
            if headers:
                try:
                    if len(headers) != 1:
                        raise ValueError()
                    auth = headers[0]
                    if not auth.startswith("Basic ") or len(auth) > 512:
                        raise ValueError()
                    value = base64.b64decode(auth[6:], validate=True)
                    if hmac.compare_digest(expected, value):
                        guard.success()
                        return True
                except (ValueError, binascii.Error):
                    guard.failed()
                else:
                    guard.failed()
            self.respond(401, "Authentication required",
                         [("WWW-Authenticate", 'Basic realm="JOKER Control Center"')])
            return False

        def do_GET(self):
            if not self.allowed():
                return
            if self.path != "/":
                self.respond(404, "Not found")
                return
            try:
                self.respond(200, render(inbox, csrf, ledger_path, health_path, enable_beta, traffic_path))
            except (sqlite3.Error, ValueError, KeyError, TypeError, OverflowError):
                self.respond(503, "Support data unavailable")

        def do_POST(self):
            if not self.allowed():
                return
            if self.path not in ("/resolve", "/issue", "/reply") or (self.path == "/issue" and not (enable_beta and ledger_path is not None)):
                self.respond(404, "Not found")
                return
            if self.headers.get_all("Origin", []) != [f"http://127.0.0.1:{self.server.server_port}"]:
                self.respond(403, "Invalid origin")
                return
            try:
                if self.headers.get("Transfer-Encoding") or self.headers.get_content_type() != "application/x-www-form-urlencoded":
                    raise ValueError()
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= 512:
                    raise ValueError()
                form = parse_qs(self.rfile.read(size).decode("ascii"), strict_parsing=True, max_num_fields=3)
                if any(len(v) != 1 for v in form.values()):
                    raise ValueError()
                if self.path == "/issue":
                    if set(form) != {"csrf", "request_id", "days"}:
                        raise ValueError()
                    if not valid_csrf(csrf, form["csrf"][0]):
                        self.respond(403, "Invalid request")
                        return
                    key = issue_beta(ledger_path, form["request_id"][0], int(form["days"][0]))
                    self.respond(200, '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><h1>Ключ создан</h1><p>Сохраните его приватно. Повторно ключ не показывается.</p><p><label>Нажмите и удерживайте ключ для копирования <textarea readonly rows="3" style="width:100%;font-size:16px;box-sizing:border-box">' + escape(key) + '</textarea></label></p><a href="/">Назад</a>')
                    return
                if self.path == "/reply":
                    if set(form) != {"ticket", "csrf", "code"} or form["code"][0] not in REPLIES:
                        raise ValueError()
                    if not valid_csrf(csrf, form["csrf"][0]):
                        self.respond(403, "Invalid request")
                        return
                    if not inbox.set_reply(form["ticket"][0], form["code"][0]):
                        self.respond(409, "Ticket unavailable")
                        return
                    self.respond(303, extra=[("Location", "/")])
                    return
                if set(form) != {"ticket", "csrf"}:
                    raise ValueError()
                ticket = form["ticket"][0]
                if not TICKET.fullmatch(ticket):
                    raise ValueError()
                if not valid_csrf(csrf, form["csrf"][0]):
                    self.respond(403, "Invalid request")
                    return
                if not inbox.resolve(ticket):
                    self.respond(409, "Ticket unavailable")
                    return
            except (BetaLimit, DuplicateRequest):
                self.respond(409, "Лимит бета-ключей или повтор запроса. Новый ключ не создан.")
                return
            except (ValueError, UnicodeError, OSError):
                self.respond(400, "Invalid request")
                return
            except sqlite3.Error:
                self.respond(503, "Support data unavailable")
                return
            self.respond(303, extra=[("Location", "/")])

    return Handler


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, default=Path("/var/lib/joker-support/inbox.sqlite3"))
    parser.add_argument("--password-file", type=Path, required=True)
    parser.add_argument("--ledger", type=Path, help="Optional subscription DB, read-only")
    parser.add_argument("--health", type=Path, help="Optional SHIELD health snapshot, read-only")
    parser.add_argument("--traffic-snapshot", type=Path, help="Optional protected beta traffic snapshot, read-only")
    parser.add_argument("--enable-beta-issuance", action="store_true", help="Opt-in; isolated test ledger only until deployment approved")
    args = parser.parse_args()
    if args.enable_beta_issuance and args.ledger is None:
        parser.error("--enable-beta-issuance requires --ledger")
    try:
        password = load_password(args.password_file)
        inbox = Inbox(args.database)
        with HTTPServer(("127.0.0.1", 8091), handler(inbox, password, args.ledger, args.health, args.enable_beta_issuance, traffic_path=args.traffic_snapshot)) as server:
            server.serve_forever()
    except (OSError, sqlite3.Error, ValueError):
        print("CONTROL_CENTER_FAILED")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
