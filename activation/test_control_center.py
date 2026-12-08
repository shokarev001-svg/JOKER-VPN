import base64
import http.client
from http.server import HTTPServer
from pathlib import Path
import re
import tempfile
import threading
import unittest
from urllib.parse import urlencode

from control_center import handler, load_password, render
from control_vouchers import issue_beta
from server import Ledger
from support_inbox import Inbox
from test_support_inbox import REPORT


class ControlCenterTests(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.TemporaryDirectory()
        self.addCleanup(self.work.cleanup)
        self.root = Path(self.work.name)
        self.inbox = Inbox(self.root / "inbox.sqlite3")
        self.ticket = self.inbox.submit(REPORT)
        self.password = "a" * 64
        self.server = HTTPServer(("127.0.0.1", 0), handler(self.inbox, self.password))
        self.thread = threading.Thread(target=self.server.serve_forever)
        self.thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.thread.join)
        self.addCleanup(self.server.shutdown)

    def request(self, method="GET", path="/", form=None, auth=True, origin=True, host=None):
        port = self.server.server_port
        headers = {}
        if auth:
            headers["Authorization"] = "Basic " + base64.b64encode(("admin:" + self.password).encode()).decode()
        if origin:
            headers["Origin"] = f"http://127.0.0.1:{port}"
        if host is not None:
            headers["Host"] = host
        body = None
        if form is not None:
            body = urlencode(form)
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        try:
            conn.request(method, path, body, headers)
            response = conn.getresponse()
            return response.status, response.read().decode(), dict(response.getheaders())
        finally:
            conn.close()

    def test_auth_and_host_required(self):
        self.assertEqual(self.request(auth=False)[0], 401)
        self.assertEqual(self.request(host="evil.example")[0], 400)
        self.assertEqual(self.request(path="/notfound")[0], 404)

    def test_mobile_dashboard_and_security_headers(self):
        code, html, headers = self.request()
        self.assertEqual(code, 200)
        self.assertIn(self.ticket, html)
        self.assertIn('name="viewport"', html)
        self.assertIn("Новые<strong>1", html)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(headers["X-Frame-Options"], "DENY")
        self.assertNotIn(self.password, html)

    def test_resolve_requires_auth_origin_and_csrf(self):
        html = self.request()[1]
        csrf = re.search(r'name="csrf" value="([a-f0-9]+)"', html).group(1)
        form = {"ticket": self.ticket, "csrf": csrf}
        self.assertEqual(self.request("POST", "/resolve", form, auth=False)[0], 401)
        self.assertEqual(self.request("POST", "/resolve", form, origin=False)[0], 403)
        self.assertEqual(self.request("POST", "/resolve", dict(form, csrf="bad"))[0], 403)
        self.assertEqual(self.inbox.recent()[0]["status"], "new")
        self.assertEqual(self.request("POST", "/resolve", form)[0], 303)
        self.assertEqual(self.inbox.recent()[0]["status"], "resolved")
        self.assertIn("Решены<strong>1", self.request()[1])

    def test_beta_panel_default_and_capacity(self):
        path = self.root / "beta.sqlite3"
        Ledger(path)
        self.assertNotIn("Бета-ключи", render(self.inbox, "a" * 64, path))
        html = render(self.inbox, "a" * 64, path, enable_beta=True)
        self.assertIn('value="30" selected', html)
        self.assertIn("Выдано: 0 из 5", html)
        keys = [issue_beta(path, f"{i:032x}", 30) for i in range(5)]
        html = render(self.inbox, "a" * 64, path, enable_beta=True)
        self.assertIn("Выдано: 5 из 5", html)
        self.assertIn("<button disabled>Создать один ключ", html)
        for key in keys:
            self.assertNotIn(key, html)

    def test_password_file_permissions(self):
        path = self.root / "password"
        path.write_text(self.password)
        path.chmod(0o600)
        self.assertEqual(load_password(path), self.password)
        path.chmod(0o644)
        with self.assertRaises(PermissionError):
            load_password(path)
        path.chmod(0o600)
        link = self.root / "link"
        link.symlink_to(path)
        with self.assertRaises(OSError):
            load_password(link)


if __name__ == "__main__":
    unittest.main()
