"""Read-only status of the five issued beta invitations; never expose credentials."""
import contextlib
import datetime
from pathlib import Path
import sqlite3
import time
from collections import Counter

from control_vouchers import BETA_LIMIT
from beta_traffic_file import read_snapshot, render_counter


def beta_members(path, now=None):
    if path is None:
        return None
    now = int(time.time() if now is None else now)
    try:
        uri = Path(path).absolute().as_uri() + "?mode=ro"
        with contextlib.closing(sqlite3.connect(uri, uri=True, timeout=1)) as db:
            db.execute("PRAGMA query_only=ON")
            db.execute("BEGIN")
            db.execute("SELECT key_hash, days, redeem_before, owner, redeemed FROM vouchers LIMIT 0")
            db.execute("SELECT token_hash, expires FROM members LIMIT 0")
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='beta_issuance'").fetchone():
                rows = []
            else:
                contact_available = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='beta_contact'").fetchone()
                contact_field = "c.seen_bucket" if contact_available else "NULL"
                contact_join = "LEFT JOIN beta_contact c ON c.key_hash=b.key_hash AND c.owner=v.owner" if contact_available else ""
                rows = db.execute(f"""
                    SELECT v.key_hash IS NOT NULL, v.owner, v.redeem_before,
                           v.redeemed, m.expires,
                           EXISTS(SELECT 1 FROM revoked_tokens r WHERE r.token_hash=v.owner), {contact_field}
                    FROM beta_issuance b
                    LEFT JOIN vouchers v ON v.key_hash=b.key_hash
                    LEFT JOIN members m ON m.token_hash=v.owner
                    {contact_join}
                    ORDER BY b.created, b.rowid LIMIT ?
                """, (BETA_LIMIT + 1,)).fetchall()
            if len(rows) > BETA_LIMIT:
                return None
            owners = Counter(row[1] for row in rows if row[1] is not None)
            result = []
            for slot, (exists, owner, deadline, redeemed, expires, revoked, seen) in enumerate(rows, 1):
                state, days = "UNKNOWN", None
                if exists and owner is None and type(deadline) is int and redeemed is None:
                    state = "INVITED" if deadline > now else "INVITATION_EXPIRED"
                elif exists and owner is not None and type(redeemed) is int:
                    if revoked:
                        state = "REVOKED"
                    elif type(expires) is int:
                        state = "ACTIVE" if expires > now else "EXPIRED"
                        days = max(0, (expires - now + 86399) // 86400)
                seen = seen if state == "ACTIVE" and type(seen) is int and 0 <= seen <= now and seen % 300 == 0 else None
                result.append({"slot": slot, "state": state, "remaining_days": days, "last_api_contact": seen,
                               "duplicate_owner": owner is not None and owners[owner] > 1})
            for slot in range(len(rows) + 1, BETA_LIMIT + 1):
                result.append({"slot": slot, "state": "UNISSUED", "remaining_days": None,
                               "duplicate_owner": False, "last_api_contact": None})
            return result
    except (OSError, sqlite3.Error, ValueError, TypeError):
        return None


LABELS = {
    "UNISSUED": "Не выдан", "INVITED": "Ожидает активации",
    "INVITATION_EXPIRED": "Срок приглашения истёк", "ACTIVE": "Подписка активна",
    "EXPIRED": "Подписка истекла", "REVOKED": "Отозвана", "UNKNOWN": "Нет достоверных данных",
}


def render_beta_members(path, now=None, traffic_path=None):
    now = int(time.time() if now is None else now)
    rows = beta_members(path, now)
    traffic = read_snapshot(traffic_path, path, now)
    header = "<h2>Пять участников бета-теста</h2>"
    if rows is None:
        return header + "<p>Нет доступных данных участников.</p>"
    cards = []
    for row in rows:
        days = row["remaining_days"]
        note = "" if days is None else f"<p>Осталось дней: {days}</p>"
        warning = "<p>Внимание: несколько ключей одной подписки.</p>" if row["duplicate_owner"] else ""
        seen = row["last_api_contact"]
        contact = "Нет данных"
        if seen is not None:
            contact = datetime.datetime.fromtimestamp(seen, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        note += f"<p>Последний запрос подписки (точность 5 мин): {contact}</p>"
        if row["state"] == "ACTIVE":
            note += render_counter(traffic, row["slot"])
        cards.append(f'<article><h2>Участник {row["slot"]:03d}</h2><p>{LABELS[row["state"]]}</p>{note}{warning}</article>')
    return header + "".join(cards) + "<p>Статус подписки не означает, что VPN сейчас подключён. Запрос подписки не доказывает VPN-сессию. Счётчики Xray могут сбрасываться при перезапуске; это не расход за весь срок. Дублированные подписки не суммировать.</p>"
