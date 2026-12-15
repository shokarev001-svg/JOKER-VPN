from concurrent.futures import ThreadPoolExecutor
import http.client
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import tempfile
import threading
import unittest

from server import DAY, Ledger, Rejected, handler


class SelfRecoveryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.now = 1800000000
        self.path = Path(self.tmp.name) / "ledger.db"
        self.ledger = Ledger(self.path, lambda: self.now, self_recovery_enabled=True)
        self.old, self.new, self.other = "a"*64, "b"*64, "c"*64
        self.voucher = self.ledger.issue(7)
        self.before = self.ledger.status(self.old, self.voucher)

    def issue(self):
        return self.ledger.issue_recovery_code(self.old)["recovery_code"]

    def test_one_use_preserves_expiry_and_revokes_old(self):
        code = self.issue()
        self.now += DAY
        self.assertEqual(self.ledger.recover_membership(self.new, code)["status"], "transferred")
        self.assertEqual(self.ledger.status(self.new)["expires_at"], self.before["expires_at"])
        self.assertEqual(self.ledger.status(self.new, self.voucher)["remaining_days"], 6)
        for token in (self.new, self.other):
            with self.assertRaises(Rejected):
                self.ledger.recover_membership(token, code)
        with self.assertRaises(Rejected):
            self.ledger.status(self.old)
        with self.assertRaises(Rejected):
            self.ledger.issue_recovery_code(self.old)
        self.assertNotIn(code.encode(), self.path.read_bytes())

    def test_disabled_recovery_preserves_unconsumed_code_across_restart(self):
        code = self.issue()
        disabled = Ledger(self.path, lambda: self.now)
        with self.assertRaises(Rejected):
            disabled.issue_recovery_code(self.old)
        with self.assertRaises(Rejected):
            disabled.recover_membership(self.new, code)
        self.assertEqual(disabled.status(self.old)["expires_at"], self.before["expires_at"])
        self.assertEqual(disabled.status(self.new)["status"], "inactive")
        enabled = Ledger(self.path, lambda: self.now, self_recovery_enabled=True)
        self.assertEqual(enabled.recover_membership(self.new, code)["status"], "transferred")
        self.assertEqual(enabled.status(self.new)["expires_at"], self.before["expires_at"])
        with self.assertRaises(Rejected):
            enabled.recover_membership(self.other, code)
        with self.assertRaises(Rejected):
            enabled.status(self.old)

    def test_reissue_invalidates_old_code(self):
        first, second = self.issue(), self.issue()
        self.assertNotEqual(first, second)
        with self.assertRaises(Rejected):
            self.ledger.recover_membership(self.new, first)
        self.ledger.recover_membership(self.new, second)
        self.assertEqual(self.ledger.status(self.new)["status"], "active")

    def test_invalid_or_ineligible_attempt_does_not_consume(self):
        code = self.issue()
        self.ledger.status(self.other, self.ledger.issue(1))
        for token, supplied in ((self.old, code), (self.other, code), (self.new, self.voucher)):
            with self.assertRaises(Rejected):
                self.ledger.recover_membership(token, supplied)
        self.ledger.recover_membership(self.new, code)

    def test_expired_or_unauthenticated_membership(self):
        with self.assertRaises(Rejected):
            self.ledger.issue_recovery_code(self.new)
        code = self.issue()
        self.now += 7 * DAY
        with self.assertRaises(Rejected):
            self.ledger.recover_membership(self.new, code)
        with self.assertRaises(Rejected):
            self.issue()
        self.assertEqual(self.ledger.status(self.new)["status"], "inactive")

    def test_concurrent_recovery_has_single_winner(self):
        code = self.issue()
        def recover(token):
            try:
                self.ledger.recover_membership(token, code)
                return True
            except Rejected:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sum(pool.map(recover, [self.new, self.other])), 1)

    def test_http_disabled_default_and_enabled_contract(self):
        self.ledger.self_recovery_enabled = False
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler(self.ledger))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        def request(path, payload, token=None):
            conn = http.client.HTTPConnection(*server.server_address, timeout=3)
            try:
                headers = {"Content-Type": "application/json"}
                if token:
                    headers["Authorization"] = "Bearer " + token
                conn.request("POST", path, json.dumps(payload), headers)
                result = conn.getresponse()
                self.assertEqual(result.getheader("Cache-Control"), "no-store")
                return result.status, json.loads(result.read())
            finally:
                conn.close()
        try:
            self.assertEqual(request("/v1/recovery/issue", {}, self.old)[0], 404)
            self.assertEqual(request("/v1/recovery/redeem", {"recovery_code": "invalid"}, self.new)[0], 404)
            self.ledger.self_recovery_enabled = True
            self.assertEqual(request("/v1/recovery/issue", {})[0], 401)
            self.assertEqual(request("/v1/recovery/issue", {"unexpected": True}, self.old)[0], 400)
            status, body = request("/v1/recovery/issue", {}, self.old)
            self.assertEqual(status, 200)
            payload = {"recovery_code": body["recovery_code"]}
            self.assertEqual(request("/v1/recovery/redeem", payload, self.new)[0], 200)
            self.assertEqual(request("/v1/recovery/redeem", payload, self.new)[0], 400)
            # Destination can retrieve status after a lost successful recovery response.
            status, body = request("/v1/status", {}, self.new)
            self.assertEqual(status, 200)
            self.assertEqual(body["expires_at"], self.before["expires_at"])
        finally:
            server.shutdown()
            server.server_close()
            thread.join()
