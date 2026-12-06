"""Read-only support incident signals, never a confirmed outage or an auto-repair."""
import argparse
import contextlib
import json
from pathlib import Path
import sqlite3
import time

LABELS = {"CONNECTION": "Подключение", "SPEED": "Скорость",
          "SUBSCRIPTION": "Подписка"}
WINDOW = 30 * 60
THRESHOLD = 2


def incident_summary(db, now):
    # Count distinct authenticated subscriptions with unresolved recent tickets.
    # Do not expose owner pseudonyms, report contents or individual ticket IDs.
    rows = db.execute(
        """SELECT json_extract(t.report, '$.problem'), COUNT(DISTINCT o.owner)
           FROM tickets t JOIN ticket_owners o ON o.ticket=t.id
           WHERE t.status='new' AND t.created>? AND t.created<=?
             AND length(o.owner)=64 AND o.owner NOT GLOB '*[^0-9a-f]*'
             AND json_valid(t.report)
           GROUP BY json_extract(t.report, '$.problem')""",
        (now - WINDOW, now)).fetchall()
    counts = {category: 0 for category in LABELS}
    for category, count in rows:
        if isinstance(category, str) and category in counts:
            counts[category] = count
    return {"window_seconds": WINDOW, "threshold": THRESHOLD,
            "counts": counts, "signals": [category for category in LABELS
                                         if counts[category] >= THRESHOLD],
            "scope": "support_reports_only", "outage_confirmed": False}


def read_summary(path, now=None):
    now = int(time.time() if now is None else now)
    uri = Path(path).absolute().as_uri() + "?mode=ro"
    with contextlib.closing(sqlite3.connect(uri, uri=True, timeout=1)) as db:
        db.execute("PRAGMA query_only=ON")
        return incident_summary(db, now)


def render_incidents(inbox):
    try:
        summary = read_summary(inbox.path, inbox.clock())
    except (OSError, sqlite3.Error, ValueError):
        return "<article><h2>Сигналы поддержки</h2><p>Данные недоступны.</p></article>"
    rows = "".join(f"<p>{LABELS[k]}: {v} отдельных подписок</p>"
                   for k, v in summary["counts"].items())
    message = ("Возможный общий сбой: " + ", ".join(LABELS[k] for k in summary["signals"])
               if summary["signals"] else "Повторяющихся сигналов выше порога нет.")
    return ("<article><h2>Сигналы поддержки — последние 30 минут</h2>"
            f"<p>{message}</p>{rows}"
            "<p>Порог: 2 отдельные подписки. Это обращения, а не подтверждение состояния VPN. "
            "Проверьте SHIELD и подключение с телефона.</p></article>")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, default=Path("/var/lib/joker-support/inbox.sqlite3"))
    args = parser.parse_args()
    try:
        result = read_summary(args.database)
    except (OSError, sqlite3.Error, ValueError):
        print(json.dumps({"scope": "support_reports_only", "state": "unavailable"}))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 2 if result["signals"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
