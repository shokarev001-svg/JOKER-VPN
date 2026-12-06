"""Integrated beta flow on disposable local databases, never production."""
import http.client
from http.server import HTTPServer
import json
from pathlib import Path
import tempfile
import threading
import unittest

from server import Ledger
from control_vouchers import issue_beta, DuplicateRequest
from support_inbox import Inbox, handler
from support_incidents import read_summary
from support_alerts import scan
from control_center import render
from test_support_inbox import REPORT


class IntegratedBetaTests(unittest.TestCase):
    def test_activation_support_incident_reply_and_resolution(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            now = 1800000000
            ledger_path = root / "ledger.sqlite3"
            ledger = Ledger(ledger_path, clock=lambda: now)
            inbox = Inbox(root / "inbox.sqlite3", clock=lambda: now)
            alerts = root / "events.sqlite3"
            tokens = ["a"*64, "b"*64]
            for i, token in enumerate(tokens):
                key = issue_beta(ledger_path, f"{i:032x}", 7, clock=lambda: now)
                self.assertEqual(ledger.status(token, key)["remaining_days"], 7)
                with self.assertRaises(DuplicateRequest):
                    issue_beta(ledger_path, f"{i:032x}", 7, clock=lambda: now)
            server = HTTPServer(("127.0.0.1", 0), handler(inbox, ledger_path))
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                def post(path, body, token):
                    conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=3)
                    try:
                        conn.request("POST", path, json.dumps(body), {"Content-Type":"application/json","Authorization":"Bearer "+token})
                        response = conn.getresponse()
                        return response.status, json.loads(response.read())
                    finally:
                        conn.close()
                tickets = []
                for token in tokens:
                    status, payload = post("/v1/support", REPORT, token)
                    self.assertEqual(status, 201)
                    tickets.append(payload["ticket"])
                self.assertEqual(read_summary(inbox.path, now)["signals"], ["CONNECTION"])
                self.assertEqual(scan(inbox.path, alerts, now)[0]["kind"], "possible_incident")
                self.assertEqual(scan(inbox.path, alerts, now), [])
                self.assertIn("Возможный общий сбой", render(inbox, "csrf", ledger_path))
                self.assertTrue(inbox.set_reply(tickets[0], "INVESTIGATING"))
                status, payload = post("/v1/support/status", {"ticket":tickets[0]}, tokens[0])
                self.assertEqual((status,payload["reply"]), (200,"INVESTIGATING"))
                self.assertEqual(post("/v1/support/status", {"ticket":tickets[0]}, tokens[1])[0],404)
                self.assertTrue(inbox.resolve(tickets[0]))
                self.assertEqual(scan(inbox.path, alerts, now)[0]["kind"], "below_threshold")
                self.assertEqual(post("/v1/support/status", {"ticket":tickets[0]}, tokens[0])[1]["status"],"resolved")
            finally:
                server.shutdown()
                thread.join()
                server.server_close()
