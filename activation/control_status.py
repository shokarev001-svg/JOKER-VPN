"""Read-only, allowlisted administrative status summaries."""
import contextlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import time

CHECKS = {
    "activation_service": "Сервис подписок",
    "docker": "Docker",
    "xray_container": "Xray",
    "sync_timer": "Таймер синхронизации",
    "sync_last_result": "Последняя синхронизация",
    "sync_recent": "Свежесть синхронизации",
    "profile_target_matches": "Адрес профиля совпадает с основным",
    "primary_local_tcp": "Основной IP (TCP)",
    "reserve_local_tcp": "Резервный IP (TCP)",
    "local_api_http": "Локальный API",
    "primary_api_https": "HTTPS API",
    "backup_timer": "Таймер резервирования",
    "backup_recent_protected": "Резервная копия",
    "memory_headroom": "Оперативная память",
    "disk_headroom": "Свободный диск",
    "load_headroom": "Нагрузка",
}


def ledger_summary(path, now=None):
    if path is None:
        return None
    now = int(time.time() if now is None else now)
    try:
        # Never instantiate Ledger: its constructor can create/migrate a database.
        uri = Path(path).absolute().as_uri() + "?mode=ro"
        with contextlib.closing(sqlite3.connect(uri, uri=True, timeout=1)) as db:
            db.execute("PRAGMA query_only=ON")
            db.execute("BEGIN")
            total, active = db.execute(
                "SELECT COUNT(*), COUNT(CASE WHEN expires > ? THEN 1 END) FROM members", (now,)
            ).fetchone()
            unused = db.execute(
                "SELECT COUNT(*) FROM vouchers WHERE owner IS NULL AND redeem_before > ?", (now,)
            ).fetchone()[0]
            return {"total": total, "active": active, "expired": total - active, "unused_keys": unused}
    except (OSError, sqlite3.Error, ValueError):
        return None


def health_summary(path, now=None, max_age=240):
    if path is None:
        return None
    now = time.time() if now is None else now
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source:
            meta = os.fstat(source.fileno())
            if not stat.S_ISREG(meta.st_mode) or meta.st_mode & 0o077:
                return None
            age = now - meta.st_mtime
            if age < 0 or age > max_age:
                return {"state": "stale", "checks": {}}
            raw = source.read(16385)
        if len(raw) > 16384:
            return None
        report = json.loads(raw)
        if type(report) is not dict or report.get("status") not in ("OK", "DEGRADED"):
            return None
        source_checks = report.get("checks")
        if type(source_checks) is not dict:
            return None
        checks = {key: source_checks[key] for key in CHECKS if type(source_checks.get(key)) is bool}
        # Never turn an incomplete snapshot into a green service status.
        required = {"activation_service", "xray_container", "sync_recent",
                    "primary_local_tcp", "primary_api_https"}
        if not required <= checks.keys():
            return None
        state = "DEGRADED" if report["status"] == "DEGRADED" or not all(checks.values()) else "OK"
        # Legacy reports have no api_tls field. Only interpret explicit nulls
        # from the new schema. Never display raw endpoint data or status strings.
        untested = []
        detail = report.get("endpoint_reachability")
        if isinstance(detail, dict) and "api_tls" in detail:
            endpoints = detail.get("endpoints")
            targets = {"primary_api_https": detail["api_tls"]}
            for label in ("primary", "reserve"):
                node = endpoints.get(label) if isinstance(endpoints, dict) else None
                targets[label + "_local_tcp"] = node.get("tcp_443") if isinstance(node, dict) else None
            for key, value in targets.items():
                if type(value) is not bool:
                    untested.append(key)
                if value is not True:
                    state = "DEGRADED"
            if detail.get("profile_target") in (None, "not_checked"):
                untested.append("profile_target_matches")
            if (detail.get("profile_target") != "match" or
                    not {"profile_target_matches", "reserve_local_tcp"} <= checks.keys()):
                state = "DEGRADED"
        return {"state": state, "checks": checks, "age_seconds": int(age), "untested": untested}
    except (OSError, ValueError, TypeError):
        return None


def render_status(ledger_path, health_path):
    ledger = ledger_summary(ledger_path)
    health = health_summary(health_path)
    subscriptions = "<p>Нет доступных данных подписок.</p>"
    if ledger is not None:
        subscriptions = ("<section>"
                         f'<div class="stat">Активные<strong>{ledger["active"]}</strong></div>'
                         f'<div class="stat">Истекли<strong>{ledger["expired"]}</strong></div>'
                         f'<div class="stat">Свободные ключи<strong>{ledger["unused_keys"]}</strong></div>'
                         "</section>")
    monitoring = "<p>Нет доступных данных мониторинга.</p>"
    if health is not None:
        if health["state"] == "stale":
            monitoring = "<p>Данные мониторинга устарели. Текущее состояние неизвестно.</p>"
        else:
            label = "Локальные проверки пройдены" if health["state"] == "OK" else "Есть неисправности"
            if health["untested"]:
                label = "Часть проверок не выполнена"
            items = ""
            for key, value in health["checks"].items():
                result = "Не проверено" if key in health["untested"] else ("OK" if value else "Ошибка")
                items += f"<p>{CHECKS[key]} — {result}</p>"
            monitoring = f'<p>{label} · возраст отчёта {health["age_seconds"]} с.</p>{items}'
    return ("<h2>Подписки (только чтение)</h2>" + subscriptions
            + "<h2>Серверный мониторинг</h2>" + monitoring
            + "<p>Локальная диагностика не подтверждает подключение VPN с телефона.</p>")
