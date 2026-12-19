"""Local JOKER health checks and protected SQLite backups. No traffic logging."""
import argparse
import contextlib
import datetime
import http.client
import ipaddress
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import stat
import subprocess
import tempfile
import time

DB = Path("/var/lib/joker-activation/ledger.sqlite3")
STATE = Path("/var/lib/joker-shield")
PROFILE = Path("/etc/joker-activation/vpn-endpoint.json")


def command(*args):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=8)
        return p.returncode, p.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return 1, ""


def service(name):
    return command("systemctl", "is-active", name)[1]


def tcp(host, port):
    try:
        with socket.create_connection((host, port), timeout=3):
            return True
    except OSError:
        return False


def api(host, port, tls=False):
    conn = None
    try:
        cls = http.client.HTTPSConnection if tls else http.client.HTTPConnection
        conn = cls(host, port, timeout=5)
        conn.request("POST", "/v1/status", body="{}", headers={"Content-Type": "application/json"})
        response = conn.getresponse()
        return response.status == 401 and json.loads(response.read(1024)) == {"error": "invalid_token"}
    except (OSError, ValueError, http.client.HTTPException):
        return False
    finally:
        if conn:
            conn.close()


def db_counts(path=DB):
    with contextlib.closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=3)) as db:
        return db.execute("SELECT COUNT(*) FROM members WHERE expires > ?", (int(time.time()),)).fetchone()[0]


def metrics():
    mem = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        key, value = line.split(":", 1)
        if key in ("MemTotal", "MemAvailable"):
            mem[key] = int(value.split()[0])
    disk = shutil.disk_usage(STATE)
    return {"memory_available_mib": mem["MemAvailable"] // 1024,
            "memory_total_mib": mem["MemTotal"] // 1024,
            "load_1m": round(os.getloadavg()[0], 2),
            "cpu_count": os.cpu_count() or 1,
            "disk_free_mib": disk.free // (1024 * 1024),
            "disk_free_pct": round(100 * disk.free / disk.total, 1)}


def backup_fresh(directory, now=None, max_age=36 * 3600):
    """Check that the latest scheduled backup is recent and protected, not its contents."""
    now = time.time() if now is None else now
    try:
        mode = directory.lstat().st_mode
        if not stat.S_ISDIR(mode) or mode & 0o077:
            return False
        candidates = sorted(directory.glob("ledger-*.sqlite3"), reverse=True)
        if not candidates:
            return False
        latest = candidates[0]
        meta = latest.lstat()
        if not stat.S_ISREG(meta.st_mode) or meta.st_mode & 0o077 or meta.st_size <= 0:
            return False
        stamp = datetime.datetime.strptime(latest.name, "ledger-%Y%m%dT%H%M%S%fZ.sqlite3")
        age = now - stamp.replace(tzinfo=datetime.timezone.utc).timestamp()
        return 0 <= age <= max_age
    except (OSError, ValueError):
        return False


def monitor_address(name):
    """Only explicit administrator targets. Never probe an address read from a profile."""
    raw = os.environ.get(name)
    if raw is None:
        return None
    address = ipaddress.IPv4Address(raw)
    # Keep special-use ranges out even on Python versions with older address tables.
    if (not address.is_global or address.is_multicast or address.is_reserved
            or address in ipaddress.IPv4Network("192.0.0.0/24")
            or address in ipaddress.IPv4Network("192.88.99.0/24")):
        raise ValueError("Expected a public unicast address")
    return str(address)


def profile_target(primary):
    """Compare only the on-disk TCP destination; this does not verify a served profile."""
    try:
        fd = os.open(PROFILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source:
            if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                return "unreadable"
            raw = source.read(16385)
        if len(raw) > 16384:
            return "invalid"
        profile = json.loads(raw.decode("utf-8"))
    except FileNotFoundError:
        return "missing"
    except (OSError, ValueError, RecursionError):
        return "unreadable"
    if (not isinstance(profile, dict) or type(profile.get("port")) is not int
            or not isinstance(profile.get("host"), str)):
        return "invalid"
    return "match" if (profile["host"] == primary and profile["port"] == 443
                       and profile.get("network") == "tcp") else "mismatch"


def endpoint_report():
    """Local reachability only. An absent reserve or API has not been tested."""
    endpoints = {label: {"tcp_443": None, "subscription_api_tls": None,
                         "vpn_handshake": "not_tested"} for label in ("primary", "reserve")}
    report = {"scope": "VPS-local", "endpoints": endpoints, "automatic_switch": False,
              "checked_at_unix": int(time.time()), "profile_target": "not_checked",
              "api_tls": None}
    try:
        primary = monitor_address("JOKER_MONITOR_PRIMARY")
        reserve = monitor_address("JOKER_MONITOR_RESERVE")
        api_host = monitor_address("JOKER_MONITOR_API")
        if primary and primary == reserve:
            raise ValueError("Reserve must be independent")
    except ValueError:
        return dict(report, state="invalid_targets")
    if not primary:
        return dict(report, state="primary_unconfigured")

    report["profile_target"] = profile_target(primary)
    if api_host:
        report["api_tls"] = api(api_host, 8444, tls=True)
    for label, ip in (("primary", primary), ("reserve", reserve)):
        if ip:
            endpoints[label]["tcp_443"] = tcp(ip, 443)
            if ip == api_host:
                endpoints[label]["subscription_api_tls"] = report["api_tls"]
    main_ok = endpoints["primary"]["tcp_443"]
    backup_ok = endpoints["reserve"]["tcp_443"]
    if reserve is None:
        state = "primary_tcp_no_reserve" if main_ok else "primary_unreachable_no_reserve"
    elif main_ok and backup_ok:
        state = "both_tcp_reachable"
    elif main_ok:
        state = "primary_tcp_only"
    elif backup_ok:
        state = "reserve_tcp_only_needs_device_test"
    else:
        state = "neither_tcp_reachable"
    return dict(report, state=state)


def health(recover=False):
    checks = {}
    recovery = "not_requested"
    activation = service("joker-activation.service")
    if recover and activation == "failed":
        marker = STATE / "last-recovery"
        try:
            last = int(marker.read_text()) if marker.exists() else 0
            if int(time.time()) - last >= 600:
                marker.write_text(str(int(time.time())))
                rc, _ = command("systemctl", "start", "joker-activation.service")
                recovery = "start_requested" if rc == 0 else "start_failed"
            else:
                recovery = "cooldown"
        except (OSError, ValueError):
            recovery = "state_error"
    checks["activation_service"] = service("joker-activation.service") == "active"
    checks["docker"] = service("docker.service") == "active"
    checks["xray_container"] = command("docker", "inspect", "-f", "{{.State.Running}}", "amnezia-xray") == (0, "true")
    checks["sync_timer"] = service("joker-vpn-sync.timer") == "active"
    checks["backup_timer"] = service("joker-shield-backup.timer") == "active"
    checks["backup_recent_protected"] = backup_fresh(STATE / "backups")
    rc, result = command("systemctl", "show", "joker-vpn-sync.service", "-p", "Result", "--value")
    checks["sync_last_result"] = rc == 0 and result == "success"
    rc, stamp = command("systemctl", "show", "joker-vpn-sync.service", "-p", "ExecMainExitTimestampMonotonic", "--value")
    try:
        age = time.clock_gettime(time.CLOCK_MONOTONIC) - int(stamp) / 1000000
        checks["sync_recent"] = rc == 0 and int(stamp) > 0 and 0 <= age <= 180
    except ValueError:
        checks["sync_recent"] = False
    reachability = endpoint_report()
    checks["profile_target_matches"] = reachability["profile_target"] == "match"
    for label, endpoint in reachability["endpoints"].items():
        # A missing reserve still degrades redundancy, with a distinct unconfigured state.
        checks[label + "_local_tcp"] = endpoint["tcp_443"] is True
    checks["local_api_http"] = api("127.0.0.1", 8088)
    checks["primary_api_https"] = reachability["api_tls"] is True
    # An open port or an unauthenticated API response cannot establish VPN readiness.
    try:
        count = db_counts()
        checks["ledger_read"] = True
    except (sqlite3.Error, OSError):
        count = None
        checks["ledger_read"] = False
    m = metrics()
    checks["memory_headroom"] = m["memory_available_mib"] >= 100
    checks["disk_headroom"] = m["disk_free_mib"] >= 256 and m["disk_free_pct"] >= 5
    checks["load_headroom"] = m["load_1m"] <= 2 * m["cpu_count"]
    report = {"status": "OK" if all(checks.values()) else "DEGRADED",
              "scope": "VPS-local; not an external VPN handshake",
              "checks": checks, "metrics": m, "active_subscriptions": count, "recovery": recovery,
              "endpoint_reachability": reachability}
    tmp = STATE / "health.tmp"
    tmp.write_text(json.dumps(report, ensure_ascii=True) + "\n")
    os.replace(tmp, STATE / "health.json")
    print(json.dumps(report, sort_keys=True))
    return 0 if all(checks.values()) else 1


def backup(source=DB, directory=STATE / "backups", keep=7):
    if type(keep) is not int or keep < 1:
        raise ValueError("backup retention must be positive")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    mode = directory.lstat().st_mode
    if not stat.S_ISDIR(mode) or mode & 0o077:
        raise OSError("backup directory must be protected")
    if shutil.disk_usage(directory).free < max(source.stat().st_size * 3, 32 * 1024 * 1024):
        raise OSError("insufficient backup space")
    fd, name = tempfile.mkstemp(prefix=".ledger-", dir=directory)
    os.close(fd)
    tmp = Path(name)
    try:
        src = sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True, timeout=5)
        try:
            dst = sqlite3.connect(tmp)
            try:
                src.backup(dst, pages=128, sleep=0.1)
                if dst.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                    raise sqlite3.DatabaseError("backup integrity")
            finally:
                dst.close()
        finally:
            src.close()
        target = directory / ("ledger-" + datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + ".sqlite3")
        os.replace(tmp, target)
        for old in sorted(directory.glob("ledger-*.sqlite3"), reverse=True)[keep:]:
            old.unlink()
        return target
    finally:
        tmp.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("health", "backup", "endpoints"))
    parser.add_argument("--recover", action="store_true")
    args = parser.parse_args()
    if args.mode == "endpoints":
        if args.recover:
            parser.error("endpoints is read-only")
        report = endpoint_report()
        print(json.dumps(report, sort_keys=True))
        if report["state"] in ("primary_unconfigured", "invalid_targets"):
            return 2
        return 0 if report["endpoints"]["primary"]["tcp_443"] else 1
    os.umask(0o077)
    try:
        STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
        if args.mode == "backup":
            backup()
            print("BACKUP_OK")
            return 0
        return health(args.recover)
    except Exception as error:
        print("SHIELD_FAILED=" + type(error).__name__)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
