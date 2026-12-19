import base64
import json
import tempfile
import unittest
from pathlib import Path

from server import DAY, Ledger, Rejected
from test_profile import ENDPOINT


class StandbyTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / 'private.sqlite3'
        self.now = 1800000000
        self.other = dict(ENDPOINT, host='1.1.1.1', sni='standby.example',
                          public_key=base64.urlsafe_b64encode(bytes(range(1, 33))).decode().rstrip('='))
        self.token = 'a' * 64

    def open(self, other):
        return Ledger(self.path, lambda: self.now, ENDPOINT, standby=other)

    def test_legacy_and_no_extra_identity_or_redemption(self):
        legacy = self.open(None)
        key = legacy.issue(7)
        before = legacy.status(self.token, key)
        old = legacy.status(self.token, include_profile=True)
        self.assertNotIn('standby', old)
        ledger = self.open(self.other)
        self.assertEqual(ledger.status(self.token), before)
        for _ in range(2):
            result = ledger.status(self.token, include_profile=True)
            self.assertEqual(result.pop('standby'), dict(self.other, schema=1))
            self.assertEqual(result, old)
            self.assertNotIn(key, json.dumps(result))
        self.assertEqual(ledger.status(self.token, key), before)
        self.assertEqual(self.open(None).status(self.token, include_profile=True), old)

    def test_inactive_expired_and_revoked_members(self):
        ledger = self.open(self.other)
        self.assertNotIn('standby', ledger.status(self.token, include_profile=True))
        ledger.status(self.token, ledger.issue(1))
        self.now += DAY
        self.assertNotIn('standby', ledger.status(self.token, include_profile=True))
        ledger.status(self.token, ledger.issue(1))
        ledger.transfer_membership(ledger.digest(self.token), ledger.digest('b' * 64))
        with self.assertRaises(Rejected):
            ledger.status(self.token, include_profile=True)

    def test_invalid_or_duplicate_node_never_enabled(self):
        for change in (dict(host=ENDPOINT['host']), dict(public_key=ENDPOINT['public_key']),
                       dict(host='127.0.0.1'), dict(host='224.1.2.3'), dict(port=80),
                       dict(privateKey='invalid'), dict(id='unexpected'), dict(network='udp')):
            with self.subTest(fields=list(change)), self.assertRaises(ValueError):
                self.open(dict(self.other, **change))
        self.assertFalse(self.path.exists())
