#!/usr/bin/env python3
"""Read-only external TCP reachability probe; run on an authorized monitor.
No credentials, packet capture, server changes or tunnel-health claims.
"""
import argparse
import concurrent.futures
import json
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
    args = parser.parse_args()
    if args.self_test:
        result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
        return 0 if result.wasSuccessful() else 1
    if args.warning_history:
        if args.node or args.now_ms is None:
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
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as executor:
        results = list(executor.map(lambda n: probe(n, args.timeout), args.node))
    print(json.dumps({"time_utc": datetime.now(timezone.utc).isoformat(),
                      "summary": summarize(results), "nodes":results}, indent=2))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
