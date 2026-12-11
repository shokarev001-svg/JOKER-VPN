"""Real socket integration tests, confined to loopback.
No external targets, credentials, subscriber traffic or VPN verification.
"""
import json
from pathlib import Path
import socket
import subprocess
import sys
import unittest

PROBE = Path(__file__).resolve().parents[1] / "joker_global_shield_probe.py"

class LoopbackProbeTests(unittest.TestCase):
    def run_probe(self, *nodes):
        command = [sys.executable, str(PROBE), "--timeout", "1"]
        for node in nodes:
            command.extend(["--node", node])
        result = subprocess.run(command, capture_output=True, text=True, timeout=15, check=True)
        return json.loads(result.stdout)

    def test_available_and_unavailable_ports(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as available, \
                socket.socket(socket.AF_INET, socket.SOCK_STREAM) as unavailable:
            available.bind(("127.0.0.1", 0))
            available.listen(4)
            unavailable.bind(("127.0.0.1", 0))
            first = available.getsockname()[1]
            second = unavailable.getsockname()[1]
            report = self.run_probe(f"available=127.0.0.1:{first}",
                                    f"unavailable=127.0.0.1:{second}")
            self.assertEqual(report["summary"], "partial_tcp_reachability")
            self.assertEqual([x["state"] for x in report["nodes"]],
                             ["tcp_reachable", "tcp_refused"])
            self.assertTrue(all(x["tunnel_verified"] is False for x in report["nodes"]))

    def test_listener_start_and_stop(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
            server.bind(("127.0.0.1", 0))
            endpoint = f"lab=127.0.0.1:{server.getsockname()[1]}"
            self.assertEqual(self.run_probe(endpoint)["nodes"][0]["state"], "tcp_refused")
            server.listen(4)
            self.assertEqual(self.run_probe(endpoint)["nodes"][0]["state"], "tcp_reachable")
        # No probe of a released port: another process could have acquired it.

if __name__ == "__main__":
    unittest.main()
