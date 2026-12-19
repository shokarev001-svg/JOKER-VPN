#!/usr/bin/env python3
"""Opt-in native Xray laboratory. Run only on an isolated test host.
All listeners, destinations and synthetic requests use IPv4 loopback.
No production credentials, Android VPN routing, external downloads or claims
of real failover. An independently verified local executable is mandatory.
"""
import argparse
import contextlib
import hashlib
import hmac
import http.client
import json
from pathlib import Path
import re
import secrets
import signal
import socket
import subprocess
import tempfile
import threading
import time
import unittest
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "127.0.0.1"
STREAM = {"network": "raw", "security": "none"}  # trusted loopback ONLY


class LabFailure(RuntimeError):
    """Only fixed, non-sensitive test labels may be reported."""
    def __init__(self, stage, case):
        super().__init__("native laboratory failed")
        self.stage = stage
        self.case = case


def server_config(port, user, canary):
    return {
        "log": {"loglevel": "none"},
        "inbounds": [{"listen": HOST, "port": port, "protocol": "vless",
                      "settings": {"clients": [{"id": user}], "decryption": "none"},
                      "streamSettings": dict(STREAM)}],
        "outbounds": [{"protocol": "freedom", "settings": {
            "redirect": f"{HOST}:{canary}",
            # Xray v26.11.9 names this field finalRules (newer docs use firewall).
            "finalRules": [
                {"action": "allow", "network": "tcp", "ip": [HOST], "port": str(canary)},
                {"action": "block", "delay": "0", "logLevel": "none"}
            ]}}]
    }


def client_config(port, peer, user):
    return {
        "log": {"loglevel": "none"},
        "inbounds": [{"listen": HOST, "port": port, "protocol": "http", "settings": {}}],
        "outbounds": [{"protocol": "vless", "settings": {
            "address": HOST, "port": peer, "id": user, "encryption": "none"},
            "streamSettings": dict(STREAM)}]
    }


class Canary:
    def __init__(self):
        self.token = secrets.token_hex(16)
        self.hits = 0
        self.lock = threading.Lock()
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                with owner.lock:
                    owner.hits += 1
                body = owner.token.encode("ascii")
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.server = ThreadingHTTPServer((HOST, 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def port(self):
        return self.server.server_address[1]

    def count(self):
        with self.lock:
            return self.hits

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *args):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)


def allocate_ports(count):
    # The disposable lab must have no competing port allocation processes.
    with contextlib.ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(count)]
        for sock in sockets:
            sock.bind((HOST, 0))
        return [sock.getsockname()[1] for sock in sockets]


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)


def start(binary, directory, name, config, stack):
    path = directory / (name + ".json")
    path.write_text(json.dumps(config), encoding="utf-8")
    checked = subprocess.run([str(binary), "run", "-test", "-config", str(path)],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             timeout=10)
    if checked.returncode:
        raise LabFailure("config_rejected", name)
    process = subprocess.Popen([str(binary), "run", "-config", str(path)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               stdin=subprocess.DEVNULL)
    stack.callback(stop, process)
    port = config["inbounds"][0]["port"]
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise LabFailure("process_exited", name)
        try:
            with socket.create_connection((HOST, port), timeout=0.2):
                return process
        except OSError:
            time.sleep(0.05)
    raise LabFailure("listener_not_ready", name)


def request(proxy_port, target_port, canary):
    conn = http.client.HTTPConnection(HOST, proxy_port, timeout=3)
    try:
        # The HTTP proxy and both possible downstream targets are local.
        # The unused target listener is deliberately not accepting.
        conn.request("GET", f"http://{HOST}:{target_port}/{secrets.token_hex(8)}",
                     headers={"Connection": "close"})
        response = conn.getresponse()
        return response.status == 200 and response.read(64) == canary.token.encode("ascii")
    except (OSError, http.client.HTTPException):
        return False
    finally:
        conn.close()


def replace_lab_client(primary_server, primary_client, primary_check,
                       start_candidate, candidate_check):
    """Lab-only bounded process replacement after confirmed local server exit.
    No production decision policy, unknown failure classification or Android
    routing. Caller owns the isolated processes and synthetic credentials.
    """
    if primary_server.poll() is None or primary_check() is not False:
        return None
    stop(primary_client)
    candidate = start_candidate()
    accepted = False
    try:
        accepted = candidate_check() is True and candidate.poll() is None
        return candidate if accepted else None
    finally:
        if not accepted:
            stop(candidate)


def run_lab(binary):
    primary_user, reserve_user, wrong_user = (str(uuid.uuid4()) for _ in range(3))
    with tempfile.TemporaryDirectory(prefix="joker-native-lab-") as tmp, \
            contextlib.ExitStack() as stack, \
            socket.socket() as unused:
        directory = Path(tmp)
        first = stack.enter_context(Canary())
        second = stack.enter_context(Canary())
        unused.bind((HOST, 0))
        target = unused.getsockname()[1]
        a, b, ca, bad, restored = allocate_ports(5)
        primary = start(binary, directory, "primary", server_config(a, primary_user, first.port), stack)
        reserve = start(binary, directory, "reserve", server_config(b, reserve_user, second.port), stack)
        primary_client = start(binary, directory, "client_primary", client_config(ca, a, primary_user), stack)

        def require(condition, label):
            if not condition:
                raise LabFailure("assertion_failed", label)

        require(request(ca, target, first), "primary response")
        require(first.count() == 1 and second.count() == 0, "primary route")
        stop(primary)
        require(not request(ca, target, first), "primary unavailable")
        require(first.count() == 1 and second.count() == 0, "no direct fallback")

        start(binary, directory, "client_wrong_id", client_config(bad, b, wrong_user), stack)
        require(not request(bad, target, second), "wrong UUID rejected")
        require(second.count() == 0, "wrong UUID did not reach canary")

        candidate = replace_lab_client(
            primary, primary_client, lambda: request(ca, target, first),
            lambda: start(binary, directory, "client_reserve", client_config(ca, b, reserve_user), stack),
            lambda: request(ca, target, second))
        require(candidate is not None, "reserve response after same-port client replacement")
        require(primary_client.poll() is not None, "old client stopped")
        require(first.count() == 1 and second.count() == 1, "reserve route")

        restored_server = start(binary, directory, "primary_restored", server_config(a, primary_user, first.port), stack)
        start(binary, directory, "client_restored", client_config(restored, a, primary_user), stack)
        require(request(restored, target, first), "restored primary response")
        require(first.count() == 2 and second.count() == 1, "restored primary route")

        # Confirm a failed replacement is actually stopped, not merely
        # marked rejected by the controller. Use only synthetic credentials.
        stop(reserve)
        rejected_processes = []
        def start_rejected():
            process = start(binary, directory, "client_rejected_replacement",
                            client_config(ca, a, wrong_user), stack)
            rejected_processes.append(process)
            return process

        rejected = replace_lab_client(
            reserve, candidate, lambda: request(ca, target, second),
            start_rejected, lambda: request(ca, target, first))
        require(rejected is None, "invalid replacement rejected")
        require(len(rejected_processes) == 1 and rejected_processes[0].poll() is not None,
                "invalid replacement process stopped")
        require(candidate.poll() is not None, "previous reserve client stopped")
        require(not request(ca, target, first), "rejected listener unavailable")
        require(first.count() == 2 and second.count() == 1, "rejected replacement no canary traffic")
        # Manual explicit restart on the same local listener proves cleanup.
        final_client = start(binary, directory, "client_after_rejection",
              client_config(ca, a, primary_user), stack)
        require(request(ca, target, first), "explicit restart after rejection")
        require(first.count() == 3 and second.count() == 1, "explicit restart route")

        # A local suspended process models an ambiguous response stall, not
        # IP blocking or DPI. The listener remains bound and the server has
        # not exited. Never turn this observation into an outage authorization.
        def unexpected_replacement():
            raise LabFailure("assertion_failed", "replacement during ambiguous stall")

        restored_server.send_signal(signal.SIGSTOP)
        try:
            require(restored_server.poll() is None, "stalled server still exists")
            require(not request(ca, target, first), "stalled response unavailable")
            require(first.count() == 3 and second.count() == 1, "no response during stall")
            require(replace_lab_client(
                restored_server, final_client, lambda: False,
                unexpected_replacement, lambda: False) is None,
                "ambiguous stall does not authorize replacement")
            require(final_client.poll() is None, "current client retained")
        finally:
            restored_server.send_signal(signal.SIGCONT)

        # A queued request may finish after resume, so only verify a fresh
        # response and that the original client and reserve route are unchanged.
        require(request(ca, target, first), "response after server resume")
        require(final_client.poll() is None and second.count() == 1, "same client after resume")
        return {"result": "PASS", "scope": "native_process_loopback_only",
                "android_vpn_verified": False, "automatic_switch_verified": False,
                "lab_client_replacement_verified": True,
                "cases": ["primary_response", "primary_unavailable",
                          "wrong_uuid_rejected", "reserve_response", "primary_restored",
                          "invalid_replacement_stopped", "rejected_listener_unavailable",
                          "explicit_restart_after_rejection", "ambiguous_stall_detected",
                          "ambiguous_stall_no_replacement", "same_client_after_resume"]}


class FixtureTests(unittest.TestCase):
    def test_only_loopback(self):
        s = server_config(1234, str(uuid.uuid4()), 1235)
        c = client_config(1236, 1234, str(uuid.uuid4()))
        self.assertEqual(s["inbounds"][0]["listen"], HOST)
        self.assertEqual(c["inbounds"][0]["listen"], HOST)
        self.assertEqual(c["outbounds"][0]["settings"]["address"], HOST)
        self.assertEqual(s["outbounds"][0]["settings"]["redirect"], HOST + ":1235")
        self.assertEqual(len(c["outbounds"]), 1)
        self.assertEqual(c["outbounds"][0]["protocol"], "vless")
        self.assertEqual(s["outbounds"][0]["settings"]["finalRules"][-1]["action"], "block")

    def test_canary_is_local_and_distinct(self):
        with Canary() as first, Canary() as second:
            self.assertNotEqual(first.token, second.token)
            self.assertNotEqual(first.port, second.port)
            self.assertEqual(first.count(), 0)
            self.assertTrue(request(first.port, first.port, first))
            self.assertEqual(first.count(), 1)
            self.assertEqual(second.count(), 0)

    def test_failure_reports_only_fixed_labels(self):
        error = LabFailure("config_rejected", "primary")
        self.assertEqual(error.stage, "config_rejected")
        self.assertEqual(error.case, "primary")
        self.assertEqual(str(error), "native laboratory failed")

    def test_lab_replacement_guard(self):
        class Process:
            def __init__(self, alive=True):
                self.alive = alive
                self.stops = 0

            def poll(self):
                return None if self.alive else 0

            def terminate(self):
                self.alive = False
                self.stops += 1

            def wait(self, timeout):
                return 0

        for exited, old_ok, new_ok, expected in (
                (False, False, True, False),
                (True, True, True, False),
                (True, None, True, False),
                (True, False, False, False),
                (True, False, None, False),
                (True, False, True, True)):
            primary = Process(alive=not exited)
            client = Process()
            reserve = Process()
            calls = []
            def start_candidate():
                self.assertFalse(client.alive)
                calls.append("start")
                return reserve
            result = replace_lab_client(primary, client, lambda: old_ok,
                                        start_candidate, lambda: new_ok)
            self.assertEqual(result is reserve, expected)
            attempted = exited and old_ok is False
            self.assertEqual(calls, ["start"] if attempted else [])
            self.assertEqual(client.stops, int(attempted))
            self.assertEqual(reserve.stops, int(attempted and not expected))

    def test_port_allocation(self):
        ports = allocate_ports(6)
        self.assertEqual(len(set(ports)), 6)
        self.assertTrue(all(1024 <= p <= 65535 for p in ports))


def membership_lab(binary):
    """Only loopback peers. Use real ledger identities but synthetic test transport.
    No live attributes from the profile are used as socket destinations.
    """
    import base64
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'activation'))
    from server import Ledger, handler
    from vpn_sync import desired_users

    completed = []

    def require(condition, label):
        if not condition:
            raise LabFailure("standby_outage", label)
        completed.append(label)

    def endpoint(host, start):
        key = base64.urlsafe_b64encode(bytes(range(start, start + 32))).decode().rstrip("=")
        return dict(host=host, port=443, network="tcp", security="reality", sni="lab.example",
                    short_id="af", public_key=key, flow="")

    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack, socket.socket() as unused:
        root = Path(tmp)
        now = int(time.time())
        db = root / "test.sqlite3"
        ledger = Ledger(db, lambda: now, endpoint("8.8.8.8", 0), standby=endpoint("1.1.1.1", 1))
        token = secrets.token_hex(32)
        before = ledger.status(token, ledger.issue(1))
        with ThreadingHTTPServer((HOST, 0), handler(ledger)) as api:
            worker = threading.Thread(target=api.serve_forever, daemon=True)
            worker.start()
            try:
                with contextlib.closing(http.client.HTTPConnection(*api.server_address, timeout=3)) as conn:
                    conn.request("POST", "/v1/status", '{"include_profile":true}',
                                 {"Authorization": "Bearer " + token, "Content-Type": "application/json"})
                    response = conn.getresponse()
                    data = json.loads(response.read(4097))
                    require(response.status == 200 and data["expires_at"] == before["expires_at"]
                            and data["vpn"]["host"] != data["standby"]["host"]
                            and "id" not in data["standby"], "paired_response")
            finally:
                api.shutdown()
                worker.join(3)
        require(not worker.is_alive() and api.fileno() == -1, "api_closed")
        identity = data["vpn"]["id"]
        require(list(desired_users(db, now).values()) == [identity], "single_member")
        unused.bind((HOST, 0))
        dest = unused.getsockname()[1]
        canaries = [stack.enter_context(Canary()) for _ in range(2)]
        a, b, ca, cb, fresh = allocate_ports(5)

        def node(name, port, credential, index):
            return start(binary, root, name, server_config(port, credential, canaries[index].port), stack)

        primary = node("main", a, identity, 0)
        reserve = node("reserve", b, identity, 1)
        start(binary, root, "first", client_config(ca, a, identity), stack)
        require(request(ca, dest, canaries[0]), "primary_response")
        stop(primary)
        require(not request(ca, dest, canaries[0]), "primary_stopped")
        start(binary, root, "second", client_config(cb, b, identity), stack)
        require(request(cb, dest, canaries[1]), "standby_without_api")
        require([c.count() for c in canaries] == [1, 1], "separate_destinations")
        reopened = node("reopened", a, identity, 0)
        require(request(ca, dest, canaries[0]), "main_restored")
        require(ledger.transfer_membership(ledger.digest(token), ledger.digest(secrets.token_hex(32))),
                "membership_transferred")
        replacement, = desired_users(db, now).values()
        require(replacement != identity, "new_identity")
        # Explicit lab reprovisioning models a completed update on both hosts.
        # This is not evidence of distributed synchronization or session cutoff.
        stop(reserve)
        stop(reopened)
        node("rotated_main", a, replacement, 0)
        node("rotated_standby", b, replacement, 1)
        require(not request(ca, dest, canaries[0]), "old_main_rejected")
        require(not request(cb, dest, canaries[1]), "old_standby_rejected")
        start(binary, root, "fresh", client_config(fresh, b, replacement), stack)
        require(request(fresh, dest, canaries[1]), "new_standby_accepted")
        require([c.count() for c in canaries] == [2, 2], "no_unexpected_requests")
        return dict(result="PASS", scope="loopback_vless_synthetic", cases=completed,
                    android_routing=False, automatic_switch=False, production_sync=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--membership", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--xray", type=Path)
    parser.add_argument("--sha256")
    args = parser.parse_args()
    if args.self_test:
        if args.xray or args.sha256:
            parser.error("self-test cannot execute a native binary")
        result = unittest.TextTestRunner(verbosity=2).run(
            unittest.defaultTestLoader.loadTestsFromTestCase(FixtureTests))
        return 0 if result.wasSuccessful() else 1
    if not args.xray or not args.sha256 or not re.fullmatch(r"[a-f0-9]{64}", args.sha256):
        parser.error("provide a trusted local Xray executable and independently verified SHA-256")
    binary = args.xray.resolve()
    try:
        digest = hashlib.sha256()
        with binary.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        if not hmac.compare_digest(digest.hexdigest(), args.sha256):
            raise LabFailure("digest_mismatch", "executable")
        report = membership_lab(binary) if args.membership else run_lab(binary)
        report["binary_sha256"] = digest.hexdigest()
        print(json.dumps(report))
        return 0
    except LabFailure as error:
        print(json.dumps({"result": "FAIL", "scope": "native_process_loopback_only",
                          "stage": error.stage, "case": error.case}))
        return 1
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        # No config bytes, credentials or raw native logs in reports.
        print(json.dumps({"result": "FAIL", "scope": "native_process_loopback_only",
                          "error_type": type(error).__name__}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
