"""Real socket integration tests, confined to loopback.
No external targets, credentials, subscriber traffic or VPN verification.
"""
import concurrent.futures
import json
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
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

class AuthenticatedLoopbackTests(unittest.TestCase):
    """TLS lab identity checks; not Xray, VPN routing or failover evidence."""

    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.cert = Path(directory.name) / "lab.crt"
        key = Path(directory.name) / "lab.key"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                        "-nodes", "-days", "1", "-subj", "/CN=localhost",
                        "-addext", "subjectAltName=DNS:localhost",
                        "-keyout", str(key), "-out", str(cls.cert)],
                       capture_output=True, check=True, timeout=30)
        cls.server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.server_context.load_cert_chain(cls.cert, key)

    def serve_once(self, listener):
        listener.settimeout(4)
        raw, _ = listener.accept()
        with raw:
            raw.settimeout(4)
            try:
                with self.server_context.wrap_socket(raw, server_side=True) as tls:
                    tls.sendall(b"lab-ok\n")
                return "tls_ok"
            except ssl.SSLError:
                return "tls_rejected"

    def request(self, listener, context, hostname):
        with socket.create_connection(listener.getsockname(), timeout=4) as raw:
            with context.wrap_socket(raw, server_hostname=hostname) as tls:
                with tls.makefile("rb") as stream:
                    return stream.readline(16)

    def test_refused_then_authenticated_on_same_endpoint(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            with self.assertRaises(ConnectionRefusedError):
                socket.create_connection(listener.getsockname(), timeout=1)
            listener.listen(1)
            context = ssl.create_default_context(cafile=str(self.cert))
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                server = pool.submit(self.serve_once, listener)
                self.assertEqual(self.request(listener, context, "localhost"), b"lab-ok\n")
                self.assertEqual(server.result(timeout=6), "tls_ok")

    def test_wrong_identity_rejected(self):
        self.assert_rejected(ssl.create_default_context(cafile=str(self.cert)), "wrong.invalid")

    def test_untrusted_certificate_rejected(self):
        # Empty trust store: deliberately excludes the generated lab certificate.
        self.assert_rejected(ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT), "localhost")

    def assert_rejected(self, context, hostname):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                server = pool.submit(self.serve_once, listener)
                with self.assertRaises(ssl.SSLCertVerificationError):
                    self.request(listener, context, hostname)
                self.assertEqual(server.result(timeout=6), "tls_rejected")

if __name__ == "__main__":
    unittest.main()
