import hashlib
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


class SupportAuthTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.now = 1800000000
        self.ledger_path = root / "ledger.sqlite3"
        self.ledger = Ledger(self.ledger_path, clock=lambda: self.now)
        self.token = "a" * 64
        self.other = "b" * 64
        for token in (self.token, self.other):
            self.ledger.status(token, self.ledger.issue(1))
        self.inbox = Inbox(root / "inbox.sqlite3", clock=lambda: self.now)
        self.server = HTTPServer(("127.0.0.1", 0), handler(self.inbox, self.ledger_path))
        thread = threading.Thread(target=self.server.serve_forever)
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(self.server.shutdown)

    def send(self, token=None, path="/v1/support", body=None):
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
        try:
            conn.request("POST", path, json.dumps(REPORT if body is None else body), headers)
            response = conn.getresponse()
            return response.status, json.loads(response.read())
        finally:
            conn.close()

    def test_authentication_and_expiry(self):
        for token in (None, "invalid", "c" * 64):
            self.assertEqual(self.send(token)[0], 401)
        self.assertEqual(self.send(self.token)[0], 201)
        self.now += 86400
        self.assertEqual(self.send(self.token)[0], 401)
        self.assertEqual(len(self.inbox.recent()), 1)

    def test_per_member_quota_and_read_only_ledger(self):
        before = self.ledger_path.read_bytes()
        for _ in range(3):
            self.assertEqual(self.send(self.token)[0], 201)
        self.assertEqual(self.send(self.token)[0], 429)
        self.assertEqual(self.send(self.other)[0], 201)
        self.now += 3601
        self.assertEqual(self.send(self.token)[0], 201)
        self.assertEqual(self.ledger_path.read_bytes(), before)

    def test_no_token_or_ledger_digest_stored_or_exposed(self):
        self.assertEqual(self.send(self.token)[0], 201)
        raw = self.inbox.path.read_bytes()
        digest = hashlib.sha256(self.token.encode()).hexdigest()
        self.assertNotIn(self.token.encode(), raw)
        self.assertNotIn(digest.encode(), raw)
        self.assertNotIn("owner", self.inbox.recent()[0])

    def test_missing_ledger_fails_closed(self):
        self.ledger_path.unlink()
        self.assertEqual(self.send(self.token)[0], 503)
        self.assertFalse(self.ledger_path.exists())
        self.assertEqual(self.inbox.recent(), [])

    def test_revocation_overrides_stale_active_membership(self):
        status, payload = self.send(self.token)
        self.assertEqual(status, 201)
        ticket = {"ticket": payload["ticket"]}
        self.assertEqual(self.send(self.token, "/v1/support/status", ticket)[0], 200)
        # Simulate inconsistent/restored membership with a current revocation record.
        with self.ledger.connect() as db:
            db.execute("INSERT INTO revoked_tokens VALUES (?, ?)",
                       (self.ledger.digest(self.token), self.now))
        before = self.ledger_path.read_bytes()
        self.assertEqual(self.send(self.token)[0], 401)
        self.assertEqual(self.send(self.token, "/v1/support/status", ticket)[0], 401)
        self.assertEqual(len(self.inbox.recent()), 1)
        self.assertEqual(self.ledger_path.read_bytes(), before)
        self.assertEqual(self.send(self.other)[0], 201)

    def test_missing_revocation_schema_fails_closed(self):
        with self.ledger.connect() as db:
            db.execute("DROP TABLE revoked_tokens")
        self.assertEqual(self.send(self.token)[0], 503)
        self.assertEqual(self.inbox.recent(), [])
