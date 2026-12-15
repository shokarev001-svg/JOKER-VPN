"""Bounded local administrator action history; no credential or ticket identifiers."""
import contextlib
import datetime
from pathlib import Path
import sqlite3

LABELS = {
    "BETA_KEY_ISSUED": "Создан бета-ключ",
    "SUPPORT_REPLY": "Отправлен ответ поддержки",
    "TICKET_RESOLVED": "Закрыта заявка",
    "MEMBERSHIP_TRANSFERRED": "Перенесена подписка",
    "PROFILE_ROTATED": "Заменён VPN-профиль",
}
MAX_EVENTS = 1000


def record_action(db, action, created):
    """Call inside the same transaction as the successful administrative mutation."""
    if action not in LABELS or type(created) is not int or not 0 <= created <= 253402300799:
        raise ValueError("invalid audit event")
    db.execute("CREATE TABLE IF NOT EXISTS admin_audit (id INTEGER PRIMARY KEY, action TEXT NOT NULL, created INTEGER NOT NULL)")
    db.execute("INSERT INTO admin_audit(action,created) VALUES (?,?)", (action,created))
    db.execute("DELETE FROM admin_audit WHERE id NOT IN (SELECT id FROM admin_audit ORDER BY id DESC LIMIT ?)", (MAX_EVENTS,))


def read_actions(path, limit=20):
    if type(limit) is not int or not 1 <= limit <= MAX_EVENTS:
        raise ValueError("invalid limit")
    uri = Path(path).absolute().as_uri() + "?mode=ro"
    with contextlib.closing(sqlite3.connect(uri,uri=True,timeout=1)) as db:
        db.execute("PRAGMA query_only=ON")
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='admin_audit'").fetchone():
            return []
        rows = db.execute("SELECT action,created FROM admin_audit ORDER BY id DESC LIMIT ?",(limit,)).fetchall()
    if any(action not in LABELS or type(created) is not int or not 0 <= created <= 253402300799
           for action,created in rows):
        raise ValueError("invalid stored audit event")
    return rows


def render_audit(inbox_path, ledger_path=None):
    rows = []
    unavailable = False
    for path in (inbox_path,ledger_path):
        if path is None:
            continue
        try:
            rows.extend(read_actions(path))
        except (OSError,sqlite3.Error,ValueError):
            unavailable = True
    rows.sort(key=lambda row:row[1],reverse=True)
    lines = "".join("<p>" + datetime.datetime.fromtimestamp(created,datetime.timezone.utc).isoformat()
                    + " · " + LABELS[action] + "</p>" for action,created in rows[:20])
    warning = "<p>Часть журнала недоступна.</p>" if unavailable else ""
    return "<article><h2>История административных действий</h2>" + warning + (lines or "<p>Нет доступных событий.</p>") + "</article>"
