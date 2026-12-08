import http.client
from http.server import HTTPServer
import json
from pathlib import Path
import tempfile
import threading
import unittest

from server import Ledger
from support_inbox import Inbox, handler
from test_support_inbox import REPORT


class SupportStatusTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.now = 1800000000
        self.token, self.other = "a" * 64, "b" * 64
        path = root / "ledger.sqlite3"
        ledger = Ledger(path, clock=lambda: self.now)
        for token in (self.token, self.other):
            ledger.status(token, ledger.issue(1))
        self.inbox = Inbox(root / "inbox.sqlite3", clock=lambda: self.now)
        self.server = HTTPServer(("127.0.0.1", 0), handler(self.inbox, path))
        thread = threading.Thread(target=self.server.serve_forever)
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(self.server.shutdown)

    def send(self, path, body, token=None):
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
        try:
            conn.request("POST", path, json.dumps(body), headers)
            response = conn.getresponse()
            return response.status, json.loads(response.read())
        finally:
            conn.close()

    def test_owner_status_transitions_without_new_ticket(self):
        _, result = self.send("/v1/support", REPORT, self.token)
        ticket = result["ticket"]
        body = {"ticket": ticket}
        self.assertEqual(self.send("/v1/support/status", body, self.token),
                         (200, {"ticket": ticket, "status": "new"}))
        self.inbox.resolve(ticket)
        self.assertEqual(self.send("/v1/support/status", body, self.token),
                         (200, {"ticket": ticket, "status": "resolved"}))
        self.assertEqual(len(self.inbox.recent()), 1)

    def test_other_member_cannot_discover_ticket(self):
        _, result = self.send("/v1/support", REPORT, self.token)
        body = {"ticket": result["ticket"]}
        self.assertEqual(self.send("/v1/support/status", body, self.other),
                         self.send("/v1/support/status", {"ticket": "0"*24}, self.other))
        self.assertEqual(self.send("/v1/support/status", body, self.other)[0], 404)
        self.assertEqual(self.send("/v1/support/status", body)[0], 401)
        self.now += 86400
        self.assertEqual(self.send("/v1/support/status", body, self.token)[0], 401)

    def test_invalid_status_body(self):
        for body in ({}, {"ticket": []}, {"ticket": "bad"}, {"ticket": "a"*24, "extra": 1}):
            self.assertEqual(self.send("/v1/support/status", body, self.token)[0], 400)
        self.assertEqual(self.inbox.recent(), [])
