"""Loopback-only HTTPS contract test; no production services or credentials."""
import http.client
from http.server import HTTPServer
import json
from pathlib import Path
import secrets
import shutil
import ssl
import subprocess
import tempfile
import threading
import unittest

from server import Ledger, handler as activation_handler
from support_inbox import Inbox, handler as support_handler
from test_support_inbox import REPORT


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL required for local TLS fixture")
class StagingTLSTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.now = 1800000000
        self.ledger = Ledger(root / "ledger.sqlite3", clock=lambda: self.now)
        self.inbox = Inbox(root / "inbox.sqlite3", clock=lambda: self.now)
        self.token, self.other = secrets.token_hex(32), secrets.token_hex(32)
        self.key = self.ledger.issue(1)
        self.other_key = self.ledger.issue(1)
        cert, private = root / "test.crt", root / "test.key"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-days", "1", "-subj", "/CN=JOKER disposable test",
             "-addext", "subjectAltName=IP:127.0.0.1",
             "-keyout", str(private), "-out", str(cert)],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=30,
        )
        self.trusted = ssl.create_default_context(cafile=str(cert))
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain(str(cert), str(private))
        activation = activation_handler(self.ledger)
        support = support_handler(self.inbox, self.ledger.path)

        class Routes(activation):
            # In-process fixture exercises actual handler code, not a deployment proxy.
            def do_POST(self):
                if self.path in ("/v1/support", "/v1/support/status"):
                    return support.do_POST(self)
                return super().do_POST()

        self.server = HTTPServer(("127.0.0.1", 0), Routes)
        self.addCleanup(self.server.server_close)
        self.server.socket = tls.wrap_socket(self.server.socket, server_side=True)
        worker = threading.Thread(target=self.server.serve_forever)
        worker.start()
        self.addCleanup(worker.join)
        self.addCleanup(self.server.shutdown)

    def post(self, path, body, token=None, context=None, host="127.0.0.1"):
        conn = http.client.HTTPSConnection(
            host, self.server.server_port, timeout=5,
            context=self.trusted if context is None else context,
        )
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        try:
            conn.request("POST", path, json.dumps(body), headers)
            reply = conn.getresponse()
            self.assertEqual(reply.getheader("Cache-Control"), "no-store")
            return reply.status, json.loads(reply.read())
        finally:
            conn.close()

    def test_https_activation_and_support_lifecycle(self):
        self.assertEqual(self.post("/v1/support", REPORT, self.token)[0], 401)
        for token, key in ((self.token, self.key), (self.other, self.other_key)):
            first = self.post("/v1/redeem", {"key": key}, token)
            self.assertEqual(first[0], 200)
            self.assertEqual(first[1]["remaining_days"], 1)
            self.assertEqual(self.post("/v1/redeem", {"key": key}, token), first)
        self.assertEqual(self.post("/v1/redeem", {"key": self.key}, self.other)[0], 400)
        status, result = self.post("/v1/support", REPORT, self.token)
        self.assertEqual(status, 201)
        ticket = result["ticket"]
        self.assertEqual(self.post("/v1/support/status", {"ticket": ticket}, self.other)[0], 404)
        self.assertTrue(self.inbox.set_reply(ticket, "INVESTIGATING"))
        self.assertEqual(self.post("/v1/support/status", {"ticket": ticket}, self.token)[1]["reply"], "INVESTIGATING")
        self.assertTrue(self.inbox.resolve(ticket))
        self.assertEqual(self.post("/v1/support/status", {"ticket": ticket}, self.token)[1]["status"], "resolved")
        self.now += 86400
        self.assertEqual(self.post("/v1/status", {}, self.token)[1]["status"], "expired")
        self.assertEqual(self.post("/v1/support/status", {"ticket": ticket}, self.token)[0], 401)

    def test_reject_untrusted_certificate_and_wrong_hostname(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.post("/v1/status", {}, self.token, context=ssl.create_default_context())
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.post("/v1/status", {}, self.token, host="localhost")
        self.assertEqual(self.post("/v1/status", {}, self.token)[1]["status"], "inactive")
