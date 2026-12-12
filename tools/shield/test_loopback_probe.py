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
        cls.reserve_cert = Path(directory.name) / "reserve.crt"
        reserve_key = Path(directory.name) / "reserve.key"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                        "-nodes", "-days", "1", "-subj", "/CN=reserve.invalid",
                        "-addext", "subjectAltName=DNS:reserve.invalid",
                        "-keyout", str(reserve_key), "-out", str(cls.reserve_cert)],
                       capture_output=True, check=True, timeout=30)
        cls.reserve_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.reserve_context.load_cert_chain(cls.reserve_cert, reserve_key)

    def serve_once(self, listener, context=None):
        listener.settimeout(4)
        raw, _ = listener.accept()
        with raw:
            raw.settimeout(4)
            try:
                with (context or self.server_context).wrap_socket(raw, server_side=True) as tls:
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

    @staticmethod
    def drop_handshake(listener):
        listener.settimeout(4)
        raw, _ = listener.accept()
        with raw:
            raw.shutdown(socket.SHUT_RDWR)

    def test_two_node_authenticated_outage_and_restoration(self):
        # Both endpoints remain bound throughout the experiment. No network
        # routing, real VPN credentials, scheduler or production endpoints.
        primary_client = ssl.create_default_context(cafile=str(self.cert))
        reserve_client = ssl.create_default_context(cafile=str(self.reserve_cert))
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as primary, \
                socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reserve, \
                concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            for listener in (primary, reserve):
                listener.bind(("127.0.0.1", 0))
                listener.listen(1)
            first = pool.submit(self.serve_once, primary)
            self.assertEqual(self.request(primary, primary_client, "localhost"), b"lab-ok\n")
            self.assertEqual(first.result(timeout=6), "tls_ok")
            outage = pool.submit(self.drop_handshake, primary)
            with self.assertRaises((ssl.SSLError, ConnectionError)):
                self.request(primary, primary_client, "localhost")
            outage.result(timeout=6)
            # Reachable TCP is not enough: reject the wrong trust anchor.
            rejected = pool.submit(self.serve_once, reserve, self.reserve_context)
            with self.assertRaises(ssl.SSLCertVerificationError):
                self.request(reserve, primary_client, "reserve.invalid")
            self.assertEqual(rejected.result(timeout=6), "tls_rejected")
            verified = pool.submit(self.serve_once, reserve, self.reserve_context)
            self.assertEqual(self.request(reserve, reserve_client, "reserve.invalid"), b"lab-ok\n")
            self.assertEqual(verified.result(timeout=6), "tls_ok")
            restored = pool.submit(self.serve_once, primary)
            self.assertEqual(self.request(primary, primary_client, "localhost"), b"lab-ok\n")
            self.assertEqual(restored.result(timeout=6), "tls_ok")

    @staticmethod
    def recover_lab(primary_request, reserve_request):
        """One attempt per local lab endpoint; never an Android routing operation."""
        for node, request in (("primary", primary_request), ("reserve", reserve_request)):
            try:
                payload = request()
            except ssl.SSLCertVerificationError:
                return "identity_rejected", node
            except (ConnectionError, TimeoutError):
                continue
            except ssl.SSLError:
                # An ambiguous TLS failure is not proof of an unavailable node.
                return "tls_unknown", node
            if payload != b"lab-ok\n":
                return "unexpected_response", node
            return "authenticated_response", node
        return "unavailable", None

    def test_automatic_lab_recovery_on_refusal(self):
        primary_client = ssl.create_default_context(cafile=str(self.cert))
        reserve_client = ssl.create_default_context(cafile=str(self.reserve_cert))
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as primary, \
                socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reserve, \
                concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            primary.bind(("127.0.0.1", 0))
            reserve.bind(("127.0.0.1", 0))
            reserve.listen(1)
            worker = pool.submit(self.serve_once, reserve, self.reserve_context)
            result = self.recover_lab(
                lambda: self.request(primary, primary_client, "localhost"),
                lambda: self.request(reserve, reserve_client, "reserve.invalid"))
            self.assertEqual(result, ("authenticated_response", "reserve"))
            self.assertEqual(worker.result(timeout=6), "tls_ok")

    def test_automatic_lab_recovery_stops_on_bad_primary_identity(self):
        wrong_client = ssl.create_default_context(cafile=str(self.reserve_cert))
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as primary, \
                concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            primary.bind(("127.0.0.1", 0))
            primary.listen(1)
            worker = pool.submit(self.serve_once, primary)
            result = self.recover_lab(
                lambda: self.request(primary, wrong_client, "localhost"),
                lambda: self.fail("reserve must not be attempted after identity rejection"))
            self.assertEqual(result, ("identity_rejected", "primary"))
            self.assertEqual(worker.result(timeout=6), "tls_rejected")

    def test_automatic_lab_recovery_exhausts_two_refused_endpoints(self):
        client = ssl.create_default_context(cafile=str(self.cert))
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as primary, \
                socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reserve:
            primary.bind(("127.0.0.1", 0))
            reserve.bind(("127.0.0.1", 0))
            attempts = []
            def request(listener, node):
                attempts.append(node)
                return self.request(listener, client, "localhost")
            result = self.recover_lab(lambda: request(primary, "primary"),
                                      lambda: request(reserve, "reserve"))
            self.assertEqual(result, ("unavailable", None))
            self.assertEqual(attempts, ["primary", "reserve"])

    def test_automatic_lab_recovery_keeps_healthy_primary(self):
        client = ssl.create_default_context(cafile=str(self.cert))
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as primary, \
                concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            primary.bind(("127.0.0.1", 0))
            primary.listen(1)
            worker = pool.submit(self.serve_once, primary)
            result = self.recover_lab(
                lambda: self.request(primary, client, "localhost"),
                lambda: self.fail("healthy primary must not trigger reserve"))
            self.assertEqual(result, ("authenticated_response", "primary"))
            self.assertEqual(worker.result(timeout=6), "tls_ok")

    def test_automatic_lab_recovery_rejects_unexpected_payload(self):
        result = self.recover_lab(lambda: b"wrong\n",
            lambda: self.fail("unexpected response must not trigger reserve"))
        self.assertEqual(result, ("unexpected_response", "primary"))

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
