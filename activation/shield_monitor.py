"""Local JOKER health checks and protected SQLite backups. No traffic logging."""
import argparse
import contextlib
import datetime
import fcntl
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import socket
import sqlite3
import stat
import subprocess
import tempfile
import time

DB = Path("/var/lib/joker-activation/ledger.sqlite3")
STATE = Path("/var/lib/joker-shield")
RECOVERY_COOLDOWN_SECONDS = 600
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
IPS = ("195.133.20.123", "147.45.156.211")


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


def active_member_count(db):
    return db.execute("SELECT COUNT(*) FROM members WHERE expires > ?", (int(time.time()),)).fetchone()[0]


def db_counts(path=DB):
    with contextlib.closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=3)) as db:
        return active_member_count(db)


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


BACKUP_NAME = re.compile(r"ledger-[0-9]{8}T[0-9]{12}Z\.sqlite3")
BACKUP_STAMP_FORMAT = "ledger-%Y%m%dT%H%M%S%fZ.sqlite3"


def scheduled_backups(directory):
    """List only filenames that this scheduled backup writer can produce."""
    candidates = []
    for path in directory.glob("ledger-*.sqlite3"):
        if not BACKUP_NAME.fullmatch(path.name):
            continue
        try:
            datetime.datetime.strptime(path.name, BACKUP_STAMP_FORMAT)
        except ValueError:
            continue
        candidates.append(path)
    return sorted(candidates, reverse=True)


def is_protected_backup(path):
    try:
        meta = path.lstat()
    except FileNotFoundError:
        return False
    return stat.S_ISREG(meta.st_mode) and not meta.st_mode & 0o077 and meta.st_size > 0


def backup_fresh(directory, now=None, max_age=36 * 3600):
    """Check that the latest scheduled backup is recent and protected, not its contents."""
    now = time.time() if now is None else now
    try:
        mode = directory.lstat().st_mode
        if not stat.S_ISDIR(mode) or mode & 0o077:
            return False
        candidates = scheduled_backups(directory)
        if not candidates:
            return False
        latest = candidates[0]
        if not is_protected_backup(latest):
            return False
        stamp = datetime.datetime.strptime(latest.name, BACKUP_STAMP_FORMAT)
        age = now - stamp.replace(tzinfo=datetime.timezone.utc).timestamp()
        return 0 <= age <= max_age
    except (OSError, ValueError):
        return False


def endpoint_report():
    """Local reachability only: never select or rewrite a user's VPN endpoint."""
    endpoints = {}
    for label, ip in zip(("primary", "reserve"), IPS):
        port_open = tcp(ip, 443)
        api_ok = api(ip, 8444, tls=True)
        endpoints[label] = {
            "tcp_443": port_open,
            "subscription_api_tls": api_ok,
            "vpn_handshake": "not_tested",
        }
    primary = endpoints["primary"]["tcp_443"]
    reserve = endpoints["reserve"]["tcp_443"]
    if primary and reserve:
        state = "both_tcp_reachable"
    elif primary:
        state = "primary_tcp_only"
    elif reserve:
        state = "reserve_tcp_only_needs_device_test"
    else:
        state = "neither_tcp_reachable"
    return {"state": state, "scope": "VPS-local",
            "endpoints": endpoints, "automatic_switch": False,
            "checked_at_unix": int(time.time())}


def recover_activation():
    """Request at most one start per cooldown for a confirmed local failure."""
    try:
        with (STATE / "recovery.lock").open("a") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return "busy"
            if service("joker-activation.service") != "failed":
                return "failure_no_longer_confirmed"
            marker = STATE / "last-recovery"
            boot_marker = STATE / "last-recovery-boot"
            boot_id = BOOT_ID.read_text().strip()
            uptime = int(time.clock_gettime(time.CLOCK_BOOTTIME))
            now = int(time.time())
            previous_boot, previous_uptime = (
                boot_marker.read_text().split() if boot_marker.exists() else (None, None)
            )
            if previous_boot == boot_id:
                elapsed = uptime - int(previous_uptime)
            else:
                last = int(marker.read_text()) if marker.exists() else None
                elapsed = now - last if last is not None else RECOVERY_COOLDOWN_SECONDS
            if elapsed < RECOVERY_COOLDOWN_SECONDS:
                return "cooldown"
            # Retain the wall-clock marker for older installs and boot changes.
            marker.write_text(str(now))
            boot_marker.write_text(f"{boot_id} {uptime}\n")
            rc, _ = command("systemctl", "start", "joker-activation.service")
            return "start_requested" if rc == 0 else "start_failed"
    except (OSError, ValueError):
        return "state_error"


def write_health_report(report):
    """Publish a complete report without sharing a temporary file with other runs."""
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=STATE,
                                         prefix=".health-", delete=False) as handle:
            temporary = Path(handle.name)
            json.dump(report, handle, ensure_ascii=True)
            handle.write("\n")
        destination = STATE / "health.json"
        with (STATE / "health-publish.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                previous = json.loads(destination.read_text(encoding="utf-8"))
            except (FileNotFoundError, ValueError):
                previous = {}
            started = report["observation_started_unix_ns"]
            prior = previous.get("observation_started_unix_ns") if isinstance(previous, dict) else None
            if type(prior) is int and started < prior <= time.time_ns():
                return False
            os.replace(temporary, destination)
            return True
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def sync_service_checks():
    # Keep Result and the exit timestamp from the same systemd status reply.
    rc, output = command("systemctl", "show", "joker-vpn-sync.service",
                         "-p", "ActiveState", "-p", "Result",
                         "-p", "ExecMainExitTimestampMonotonic")
    if rc != 0:
        return False, False
    properties = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
    if properties.get("ActiveState") not in {"inactive", "failed"}:
        return False, False
    try:
        stamp = int(properties.get("ExecMainExitTimestampMonotonic", ""))
    except ValueError:
        return False, False
    age = time.monotonic_ns() // 1000 - stamp
    success = properties["ActiveState"] == "inactive" and properties.get("Result") == "success"
    return success, stamp > 0 and 0 <= age <= 180_000_000


def health(recover=False):
    observation_started = time.time_ns()
    checks = {}
    recovery = "not_requested"
    if recover and service("joker-activation.service") == "failed":
        recovery = recover_activation()
    checks["activation_service"] = service("joker-activation.service") == "active"
    checks["docker"] = service("docker.service") == "active"
    checks["xray_container"] = command("docker", "inspect", "-f", "{{.State.Running}}", "amnezia-xray") == (0, "true")
    checks["sync_timer"] = service("joker-vpn-sync.timer") == "active"
    checks["backup_timer"] = service("joker-shield-backup.timer") == "active"
    checks["backup_recent_protected"] = backup_fresh(STATE / "backups")
    checks["sync_last_result"], checks["sync_recent"] = sync_service_checks()
    reachability = endpoint_report()
    for label, endpoint in reachability["endpoints"].items():
        checks[label + "_local_tcp"] = endpoint["tcp_443"]
    checks["local_api_http"] = api("127.0.0.1", 8088)
    checks["primary_api_https"] = reachability["endpoints"]["primary"]["subscription_api_tls"]
    # The reserve TLS API is informational until its listener/certificate is provisioned.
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
              "observation_started_unix_ns": observation_started,
              "scope": "VPS-local; not an external VPN handshake",
              "checks": checks, "metrics": m, "active_subscriptions": count, "recovery": recovery,
              "endpoint_reachability": reachability}
    if not write_health_report(report):
        print("SHIELD_REPORT_SUPERSEDED")
        return 1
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
                # A physically valid SQLite file can still be the wrong database.
                active_member_count(dst)
            finally:
                dst.close()
        finally:
            src.close()
        target = directory / ("ledger-" + datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + ".sqlite3")
        with tmp.open("rb") as snapshot:
            os.fsync(snapshot.fileno())
        os.replace(tmp, target)
        # Keep older copies until the new name is durable.
        directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
        # A future-dated file after a clock correction must not displace
        # the backup just validated and published by this run. Leave unsafe
        # entries untouched and do not count them toward protected retention.
        retained = [path for path in scheduled_backups(directory)
                    if path.name <= target.name and is_protected_backup(path)]
        for old in retained[keep:]:
            old.unlink(missing_ok=True)
        return target
    finally:
        tmp.unlink(missing_ok=True)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("health", "backup"))
    parser.add_argument("--recover", action="store_true")
    args = parser.parse_args()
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
