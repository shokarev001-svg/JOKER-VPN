#!/usr/bin/env python3
"""Read-only external TCP reachability probe; run on an authorized monitor.
No credentials, packet capture, server changes or tunnel-health claims.
"""
import argparse
import concurrent.futures
import json
import hmac
import hashlib
import re
import socket
import sys
import time
import unittest
from datetime import datetime, timezone

def parse_node(value):
    node_id, sep, address = value.partition("=")
    host, colon, port = address.rpartition(":")
    if not sep or not colon or not re.fullmatch(r"[a-zA-Z0-9_-]{1,48}", node_id) or not host:
        raise argparse.ArgumentTypeError("expected NODE_ID=HOST:PORT")
    try:
        port = int(port)
        if not 1 <= port <= 65535:
            raise ValueError()
    except ValueError:
        raise argparse.ArgumentTypeError("invalid TCP port")
    return node_id, host.strip("[]"), port

def probe(node, timeout=5.0, connect=socket.create_connection):
    node_id, host, port = node
    start = time.monotonic()
    try:
        with connect((host, port), timeout=timeout):
            state = "tcp_reachable"
    except socket.gaierror:
        state = "dns_error"
    except TimeoutError:
        state = "tcp_timeout"
    except ConnectionRefusedError:
        state = "tcp_refused"
    except OSError:
        state = "network_error"
    return {"node_id": node_id, "state": state,
            "elapsed_ms": round((time.monotonic() - start) * 1000),
            "tunnel_verified": False}

def summarize(results):
    if not results:
        return "unknown"
    if all(r["state"] == "tcp_reachable" for r in results):
        return "all_tcp_reachable"
    if any(r["state"] == "tcp_reachable" for r in results):
        return "partial_tcp_reachability"
    return "no_tcp_reachability_observed"

def early_warning(samples, now_ms):
    """Advisory only: recent repeated TCP delays/failures, not censorship proof.
    One authorized node and monitor, one monotonic time base. No routing.
    """
    def result(state):
        return {"state": state, "tunnel_verified": False}
    if type(now_ms) is not int or now_ms < 0 or not isinstance(samples, list) or not 6 <= len(samples) <= 12:
        return result("insufficient")
    allowed = {"tcp_reachable", "tcp_timeout", "tcp_refused", "dns_error", "network_error"}
    for sample in samples:
        if not isinstance(sample, dict):
            return result("insufficient")
        t, delay, state = sample.get("at_ms"), sample.get("elapsed_ms"), sample.get("state")
        if type(t) is not int or not 0 <= t <= now_ms or type(delay) is not int or not 0 <= delay <= 30000 or not isinstance(state, str) or state not in allowed:
            return result("insufficient")
    if now_ms - samples[-1]["at_ms"] > 75000 or any(
            not 45000 <= b["at_ms"] - a["at_ms"] <= 75000 for a, b in zip(samples, samples[1:])):
        return result("insufficient")
    recent = samples[-3:]
    baseline = samples[-6:-3]
    if sum(s["state"] != "tcp_reachable" for s in recent) >= 2:
        return result("repeated_reachability_failure")
    if any(s["state"] != "tcp_reachable" for s in recent + baseline):
        return result("mixed_evidence")
    old = sorted(s["elapsed_ms"] for s in baseline)[1]
    new = sorted(s["elapsed_ms"] for s in recent)[1]
    if new >= max(250, old * 2, old + 150):
        return result("latency_watch")
    return result("no_warning")

def corroborate_warnings(node_id, generation, now_ms, trusted_domains, reports):
    """Advisory correlation only. Caller authenticates each report, maps its
    monitor to an independent fault domain and supplies comparable UTC times.
    This function cannot establish monitor independence or tunnel health.
    """
    def result(state, failed=0, watch=0, quiet=0):
        return {"state": state, "failed_domains": failed, "watch_domains": watch,
                "quiet_domains": quiet, "tunnel_verified": False}
    def valid_id(value):
        return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,48}", value) is not None
    if (not valid_id(node_id) or type(generation) is not int or generation <= 0
            or type(now_ms) is not int or now_ms < 0
            or not isinstance(trusted_domains, list) or not 2 <= len(trusted_domains) <= 16
            or not all(valid_id(d) for d in trusted_domains)
            or len(set(trusted_domains)) != len(trusted_domains)
            or not isinstance(reports, list) or len(reports) > 64):
        return result("insufficient")
    votes = {}
    states = {"no_warning", "latency_watch", "repeated_reachability_failure",
              "mixed_evidence", "insufficient"}
    for report in reports:
        if not isinstance(report, dict):
            return result("insufficient")
        domain = report.get("domain")
        stamp = report.get("observed_at_ms")
        state = report.get("state")
        if (not valid_id(domain) or domain not in trusted_domains
                or report.get("node_id") != node_id
                or type(report.get("generation")) is not int or report["generation"] != generation
                or type(stamp) is not int or not 0 <= stamp <= now_ms or now_ms - stamp > 120000
                or not isinstance(state, str) or state not in states
                or report.get("tunnel_verified") is not False):
            return result("insufficient")
        votes.setdefault(domain, set()).add(state)
    if any(len(v) != 1 for v in votes.values()):
        return result("conflicting_evidence")
    failed = sum(v == {"repeated_reachability_failure"} for v in votes.values())
    watch = sum(v == {"latency_watch"} for v in votes.values())
    quiet = sum(v == {"no_warning"} for v in votes.values())
    if failed and quiet:
        state = "path_disagreement"
    elif failed >= 2:
        state = "corroborated_reachability_warning"
    elif failed or watch:
        state = "watch"
    elif quiet >= 2:
        state = "no_warning_observed"
    else:
        state = "insufficient"
    return result(state, failed, watch, quiet)


_REPORT_FIELDS = {"domain", "node_id", "generation", "observed_at_ms", "state", "tunnel_verified"}


def _report_mac(report, key):
    """Versioned canonical encoding for advisory reports; no keys in output."""
    if not isinstance(report, dict) or set(report) != _REPORT_FIELDS:
        raise ValueError("invalid report fields")
    if type(key) is not bytes or len(key) != 32:
        raise ValueError("invalid monitor key")
    for field in ("domain", "node_id"):
        if not isinstance(report[field], str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,48}", report[field]):
            raise ValueError("invalid identifier")
    for field in ("generation", "observed_at_ms"):
        if type(report[field]) is not int or not 0 <= report[field] < 2**63:
            raise ValueError("invalid numeric field")
    if report["generation"] == 0 or report["tunnel_verified"] is not False:
        raise ValueError("invalid report context")
    if not isinstance(report["state"], str) or report["state"] not in (
            "no_warning", "latency_watch", "repeated_reachability_failure",
            "mixed_evidence", "insufficient"):
        raise ValueError("invalid state")
    payload = json.dumps(report, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return hmac.new(key, b"JOKER-MONITOR-V1\x00" + payload, hashlib.sha256).hexdigest()


def authenticate_warning_reports(node_id, generation, now_ms, domain_keys, envelopes):
    """Verify every report before correlation. Keys are independent 32-byte
    secrets supplied via trusted local provisioning, not report contents.
    This is symmetric authentication, not proof of measurement accuracy or
    independent fault domains. Stateless; freshness and one vote per domain
    limit replay impact, but do not provide persistent replay protection.
    No transport, routing or VPN health authority.
    """
    def reject():
        return {"state": "authentication_failed", "failed_domains": 0,
                "watch_domains": 0, "quiet_domains": 0, "tunnel_verified": False}
    if (not isinstance(domain_keys, dict) or not 2 <= len(domain_keys) <= 16
            or not all(isinstance(d, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,48}", d)
                       and type(k) is bytes and len(k) == 32 for d, k in domain_keys.items())
            or len(set(domain_keys.values())) != len(domain_keys)
            or not isinstance(envelopes, list) or len(envelopes) > 64):
        return reject()
    verified = []
    for envelope in envelopes:
        if not isinstance(envelope, dict) or set(envelope) != {"report", "mac"}:
            return reject()
        report, mac = envelope["report"], envelope["mac"]
        if not isinstance(report, dict) or not isinstance(mac, str) or not re.fullmatch(r"[0-9a-f]{64}", mac):
            return reject()
        domain = report.get("domain")
        if not isinstance(domain, str) or domain not in domain_keys:
            return reject()
        snapshot = report.copy()
        try:
            expected = _report_mac(snapshot, domain_keys[domain])
        except ValueError:
            return reject()
        if not hmac.compare_digest(mac, expected):
            return reject()
        verified.append(snapshot)
    return corroborate_warnings(node_id, generation, now_ms, list(domain_keys), verified)


def observe(node, count, timeout, emit, clock=time.monotonic, pause=time.sleep, measure=probe):
    """Finite, read-only monitoring session for one authorized endpoint.
    No history across process restarts; no subscriber information or routing.
    """
    if type(count) is not int or not 6 <= count <= 12 or not 0.5 <= timeout <= 15:
        raise ValueError("invalid observation budget")
    history = []
    start = clock()
    for i in range(count):
        due = start + i * 60
        remaining = due - clock()
        if remaining > 0:
            pause(remaining)
        measurement = measure(node, timeout)
        now_ms = int(clock() * 1000)
        history.append({"at_ms": now_ms, "state": measurement["state"],
                        "elapsed_ms": measurement["elapsed_ms"]})
        emit({"node_id": node[0], "sample": i + 1,
              "observation": history[-1].copy(),
              "warning": early_warning(history, now_ms)})
    return len(history)


class Tests(unittest.TestCase):
    def test_early_warning(self):
        def samples(delays, states=None):
            return [{"at_ms": (i + 1) * 60000, "elapsed_ms": v,
                     "state": states[i] if states else "tcp_reachable"} for i, v in enumerate(delays)]
        def check(data, expected, now=360000):
            self.assertEqual(early_warning(data, now), {"state": expected, "tunnel_verified": False})
        normal = samples([100] * 6)
        check(normal, "no_warning")
        check(samples([100, 100, 100, 260, 300, 350]), "latency_watch")
        check(samples([100, 100, 100, 100, 100, 1000]), "no_warning")
        check(samples([100] * 6, ["tcp_reachable"] * 4 + ["tcp_timeout", "tcp_refused"]), "repeated_reachability_failure")
        check(samples([100] * 6, ["tcp_reachable"] * 5 + ["dns_error"]), "mixed_evidence")
        check(normal[:5], "insufficient")
        check(normal, "insufficient", 435001)
        check(normal, "insufficient", 359999)
        check(normal[::-1], "insufficient")
        check([dict(s, elapsed_ms=-1) for s in normal], "insufficient")
        check([dict(s, state=[]) for s in normal], "insufficient")

    def test_observe_finite_history(self):
        time_value = [1000.0]
        events = []
        calls = []
        def clock():
            return time_value[0]
        def pause(seconds):
            self.assertGreaterEqual(seconds, 0)
            time_value[0] += seconds
        def measure(node, timeout):
            calls.append((node, timeout))
            time_value[0] += 0.1
            return {"state": "tcp_reachable", "elapsed_ms": 100 if len(calls) <= 3 else 350}
        node = ("lab", "localhost", 443)
        self.assertEqual(observe(node, 6, 1, events.append, clock, pause, measure), 6)
        self.assertEqual(calls, [(node, 1)] * 6)
        self.assertEqual([x["warning"]["state"] for x in events],
                         ["insufficient"] * 5 + ["latency_watch"])
        self.assertEqual([x["sample"] for x in events], list(range(1, 7)))
        self.assertTrue(all(not x["warning"]["tunnel_verified"] for x in events))
        self.assertNotIn("localhost", json.dumps(events))
        for count in (0, 5, 13, True):
            with self.assertRaises(ValueError):
                observe(node, count, 1, events.append, clock, pause, measure)
        with self.assertRaises(ValueError):
            observe(node, 6, 16, events.append, clock, pause, measure)
        self.assertEqual(len(calls), 6)

    def test_corroborate_warnings(self):
        def report(domain, state="repeated_reachability_failure", **changes):
            return dict({"domain": domain, "node_id": "lab", "generation": 9,
                         "observed_at_ms": 1000000, "state": state,
                         "tunnel_verified": False}, **changes)
        a, b = report("a"), report("b")
        def check(data, expected, domains=None):
            value = corroborate_warnings("lab", 9, 1000000,
                                        ["a", "b"] if domains is None else domains, data)
            self.assertEqual(value["state"], expected)
            self.assertIs(value["tunnel_verified"], False)
            return value
        self.assertEqual(check([a, b], "corroborated_reachability_warning")["failed_domains"], 2)
        self.assertEqual(check([a, a], "watch")["failed_domains"], 1)
        check([a, report("b", "no_warning")], "path_disagreement")
        check([a, report("a", "no_warning")], "conflicting_evidence")
        check([report("a", "no_warning"), report("b", "no_warning")], "no_warning_observed")
        check([report("a", "latency_watch")], "watch")
        check([report("a", "mixed_evidence")], "insufficient")
        check([a, report("c")], "insufficient")
        check([a, report("b", generation=8)], "insufficient")
        check([a, report("b", observed_at_ms=879999)], "insufficient")
        check([a, report("b", observed_at_ms=1000001)], "insufficient")
        check([a, report("b", node_id="other")], "insufficient")
        check([a, report("b", tunnel_verified=True)], "insufficient")
        check([a, b], "insufficient", ["a", "a"])
        check([], "insufficient")
        check([a] * 65, "insufficient")

    def test_authenticated_warning_reports(self):
        # Synthetic independent lab keys, never production credentials.
        keys = {"a": bytes(range(32)), "b": bytes(range(32, 64))}
        def envelope(domain):
            report = {"domain": domain, "node_id": "lab", "generation": 9,
                      "observed_at_ms": 1000000, "state": "repeated_reachability_failure",
                      "tunnel_verified": False}
            return {"report": report, "mac": _report_mac(report, keys[domain])}
        a, b = envelope("a"), envelope("b")
        def verify(data, expected, trust=None, now=1000000, generation=9):
            result = authenticate_warning_reports("lab", generation, now,
                keys if trust is None else trust, data)
            self.assertEqual(result["state"], expected)
            self.assertIs(result["tunnel_verified"], False)
        verify([a, b], "corroborated_reachability_warning")
        verify([a, a], "watch")
        verify([a, b], "insufficient", now=1120001)
        verify([a, b], "insufficient", generation=10)
        verify([a, b], "authentication_failed", {"a": keys["a"], "b": keys["a"]})
        verify([a, b], "authentication_failed", {"a": keys["a"], "b": b"x"})
        verify([a, dict(b, mac="0" * 64)], "authentication_failed")
        verify([a, dict(b, mac=b["mac"][:-1])], "authentication_failed")
        verify([a, dict(b, report=dict(b["report"], state="no_warning"))], "authentication_failed")
        verify([a, dict(b, report=dict(b["report"], domain="a"))], "authentication_failed")
        verify([a, dict(b, report=dict(b["report"], domain="unknown"))], "authentication_failed")
        verify([a, dict(b, report=dict(b["report"], observed_at_ms=1000001))], "authentication_failed")
        verify([a, dict(b, report=dict(b["report"], tunnel_verified=True))], "authentication_failed")
        verify([a, dict(b, report=dict(b["report"], extra="x"))], "authentication_failed")
        verify([a, dict(b, report=dict(b["report"], domain=[]))], "authentication_failed")
        verify([a] * 65, "authentication_failed")

    def test_parser(self):
        self.assertEqual(parse_node("one=localhost:443"), ("one","localhost",443))
        for value in ("bad", "one=host:0", "one=host:65536"):
            with self.assertRaises(argparse.ArgumentTypeError):
                parse_node(value)
    def test_errors(self):
        for error, state in [(TimeoutError(), "tcp_timeout"),
                             (ConnectionRefusedError(), "tcp_refused"),
                             (socket.gaierror(), "dns_error"),
                             (OSError(), "network_error")]:
            def connect(*args, **kwargs):
                raise error
            result = probe(("one","localhost",443), connect=connect)
            self.assertEqual(result["state"], state)
            self.assertFalse(result["tunnel_verified"])
    def test_success(self):
        class Connection:
            def __enter__(self): return self
            def __exit__(self, *args): pass
        result = probe(("one","localhost",443), connect=lambda *a, **k: Connection())
        self.assertEqual(result["state"], "tcp_reachable")
        self.assertFalse(result["tunnel_verified"])
    def test_summary(self):
        self.assertEqual(summarize([]), "unknown")
        self.assertEqual(summarize([{"state":"tcp_reachable"},{"state":"tcp_timeout"}]), "partial_tcp_reachability")
        self.assertEqual(summarize([{"state":"tcp_timeout"}]), "no_tcp_reachability_observed")
        self.assertEqual(summarize([{"state":"tcp_reachable"}]), "all_tcp_reachable")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node", type=parse_node, action="append", default=[])
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--warning-history", action="store_true",
                        help="read one authorized node's monotonic samples JSON array from stdin; no network I/O")
    parser.add_argument("--now-ms", type=int, help="current time in the same monotonic time base")
    parser.add_argument("--correlate-warnings", action="store_true", help="evaluate authenticated monitor reports supplied as a JSON object on stdin; no network I/O")
    parser.add_argument("--observe-count", type=int, help="finite monitoring session: 6–12 samples, one authorized node, approximately one minute apart")
    args = parser.parse_args()
    if args.self_test:
        result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
        return 0 if result.wasSuccessful() else 1
    if args.correlate_warnings:
        if args.node or args.warning_history or args.now_ms is not None or args.observe_count is not None:
            parser.error("--correlate-warnings cannot be combined with probe/history options")
        raw = sys.stdin.read(65537)
        if len(raw) > 65536:
            parser.error("report input exceeds limit")
        try:
            data = json.loads(raw)
            if not isinstance(data, dict) or set(data) != {"node_id", "generation", "now_ms", "trusted_domains", "reports"}:
                raise ValueError("invalid input")
        except (ValueError, RecursionError):
            parser.error("invalid report JSON")
        print(json.dumps(corroborate_warnings(**data)))
        return 0
    if args.warning_history:
        if args.node or args.now_ms is None or args.observe_count is not None:
            parser.error("--warning-history requires --now-ms and no --node")
        raw = sys.stdin.read(32769)
        if len(raw) > 32768:
            parser.error("history exceeds input limit")
        try:
            samples = json.loads(raw)
        except (ValueError, RecursionError):
            parser.error("invalid history JSON")
        print(json.dumps(early_warning(samples, args.now_ms)))
        return 0
    if args.now_ms is not None:
        parser.error("--now-ms requires --warning-history")
    if not 1 <= len(args.node) <= 16 or not 0.5 <= args.timeout <= 15:
        parser.error("provide 1–16 nodes and timeout 0.5–15 seconds")
    if len({n[0] for n in args.node}) != len(args.node):
        parser.error("node identifiers must be unique")
    if args.observe_count is not None:
        if len(args.node) != 1 or not 6 <= args.observe_count <= 12:
            parser.error("--observe-count requires exactly one authorized node and 6–12 samples")
        observe(args.node[0], args.observe_count, args.timeout,
                lambda event: print(json.dumps(event), flush=True))
        return 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
        results = list(executor.map(lambda n: probe(n, args.timeout), args.node))
    print(json.dumps({"time_utc": datetime.now(timezone.utc).isoformat(),
                      "summary": summarize(results), "nodes":results}, indent=2))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
