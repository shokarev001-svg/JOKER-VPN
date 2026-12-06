import base64
import http.client
from http.server import HTTPServer
from pathlib import Path
import tempfile
import threading
import unittest

from control_center import AuthGuard, handler, valid_csrf
from support_inbox import Inbox


class AdminAuthGuardTests(unittest.TestCase):
    def test_limit_and_expiry(self):
        now = [100]
        guard = AuthGuard(lambda:now[0])
        for _ in range(5):
            guard.failed()
        self.assertEqual(guard.remaining(),60)
        now[0] += 60
        self.assertEqual(guard.remaining(),0)

    def test_success_and_rolling_window(self):
        now = [100]
        guard = AuthGuard(lambda:now[0])
        for _ in range(4):
            guard.failed()
        guard.success()
        guard.failed()
        self.assertEqual(guard.remaining(),0)
        now[0] += 61
        for _ in range(4):
            guard.failed()
        self.assertEqual(guard.remaining(),0)

    def test_invalid_unicode_csrf(self):
        self.assertFalse(valid_csrf("a"*64,"Ж"*64))
        self.assertFalse(valid_csrf("a"*64,"b"*64))
        self.assertTrue(valid_csrf("a"*64,"a"*64))

    def test_http_cooldown_applies_to_admin_actions(self):
        with tempfile.TemporaryDirectory() as work:
            now = [100]
            inbox = Inbox(Path(work)/"inbox.sqlite3")
            server = HTTPServer(("127.0.0.1",0),handler(inbox,"a"*64,clock=lambda:now[0]))
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                def request(password=None,method="GET",path="/"):
                    headers = {}
                    if password is not None:
                        headers["Authorization"] = "Basic "+base64.b64encode(("admin:"+password).encode()).decode()
                    conn = http.client.HTTPConnection("127.0.0.1",server.server_port,timeout=3)
                    try:
                        conn.request(method,path,headers=headers)
                        response = conn.getresponse()
                        response.read()
                        return response.status,response.getheader("Retry-After")
                    finally:
                        conn.close()
                for _ in range(8):
                    self.assertEqual(request()[0],401)
                for _ in range(5):
                    self.assertEqual(request("wrong")[0],401)
                self.assertEqual(request("a"*64),(429,"60"))
                self.assertEqual(request("a"*64,"POST","/issue")[0],429)
                now[0] += 60
                self.assertEqual(request("a"*64)[0],200)
            finally:
                server.shutdown()
                thread.join()
                server.server_close()
