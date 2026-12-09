#!/usr/bin/env python3
"""Read-only external TCP reachability probe; run on an authorized monitor.
No credentials, packet capture, server changes or tunnel-health claims.
"""
import argparse
import concurrent.futures
import json
import re
import socket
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

class Tests(unittest.TestCase):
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
    args = parser.parse_args()
    if args.self_test:
        result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
        return 0 if result.wasSuccessful() else 1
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
