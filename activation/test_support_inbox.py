import http.client
import json
from pathlib import Path
import tempfile
import threading
import unittest
from http.server import HTTPServer

from support_inbox import Inbox, InboxFull, handler

REPORT = dict(app_version_code=10, android_api=34, problem="CONNECTION",
              profile_present=True, service_running=False, local_check="DISCONNECTED")


class SupportInboxTests(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.TemporaryDirectory()
        self.addCleanup(self.work.cleanup)
        self.now = 1800000000
        self.inbox = Inbox(Path(self.work.name) / "inbox.sqlite3", clock=lambda: self.now,
                           hourly_limit=2, capacity=3)

    def test_submit_list_resolve(self):
        first = self.inbox.submit(REPORT)
        second = self.inbox.submit(REPORT)
        self.assertNotEqual(first, second)
        self.assertEqual(len(first), 24)
        self.assertTrue(self.inbox.resolve(first))
        self.assertFalse(self.inbox.resolve(first))
        self.assertEqual({r["id"]: r["status"] for r in self.inbox.recent()},
                         {first: "resolved", second: "new"})

    def test_reject_extra_fields_and_invalid_types(self):
        for report in (dict(REPORT, token="secret"), dict(REPORT, android_api=True),
                       dict(REPORT, problem=[]), dict(REPORT, local_check="arbitrary text"),
                       dict(REPORT, profile_present="true"), {}):
            with self.subTest(report=report):
                with self.assertRaises(ValueError):
                    self.inbox.submit(report)
        self.assertEqual(self.inbox.recent(), [])

    def test_rate_and_storage_limits(self):
        self.inbox.submit(REPORT)
        self.inbox.submit(REPORT)
        with self.assertRaises(InboxFull):
            self.inbox.submit(REPORT)
        self.now += 3601
        self.inbox.submit(REPORT)
        with self.assertRaises(InboxFull):
            self.inbox.submit(REPORT)

    def test_private_storage(self):
        self.assertEqual(self.inbox.path.stat().st_mode & 0o777, 0o600)
        self.inbox.path.chmod(0o644)
        with self.assertRaises(PermissionError):
            Inbox(self.inbox.path)

    def test_http_submission_and_no_admin_http_access(self):
        with HTTPServer(("127.0.0.1", 0), handler(self.inbox)) as server:
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                def request(method, path, body=None):
                    conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=3)
                    try:
                        conn.request(method, path, body, {"Content-Type": "application/json"})
                        response = conn.getresponse()
                        return response.status, json.loads(response.read())
                    finally:
                        conn.close()
                code, payload = request("POST", "/v1/support", json.dumps(REPORT))
                self.assertEqual(code, 201)
                self.assertEqual(payload["status"], "new")
                self.assertEqual(request("POST", "/v1/support", "{}")[0], 400)
                self.assertEqual(request("POST", "/v1/support", "x" * 1025)[0], 400)
                self.assertEqual(request("GET", "/v1/support")[0], 404)
                self.assertEqual(request("GET", "/admin")[0], 404)
            finally:
                server.shutdown()
                thread.join()


if __name__ == "__main__":
    unittest.main()
