import json
from pathlib import Path
import tempfile
import unittest

from beta_traffic import parse_counters, snapshot, identities
from control_vouchers import issue_beta
from server import Ledger
from vpn_sync import SyncError


class FakeStats:
    def __init__(self):
        self.calls = []
        self.failure = False

    def api(self, command, extra):
        self.calls.append((command, extra))
        if self.failure:
            raise SyncError("unavailable")
        prefix = extra[0].removeprefix("-pattern=")
        return json.dumps({"stat": [{"name": prefix+"uplink", "value": "123"},
                                    {"name": prefix+"downlink", "value": 456}]})


class BetaTrafficTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "ledger.db"
        self.now = 1800000000
        self.ledger = Ledger(self.path, clock=lambda: self.now)
        self.xray = FakeStats()

    def activate(self, n, token=None):
        token = token or f"{n+1:064x}"
        key = issue_beta(self.path, f"{n:032x}", 30, clock=lambda: self.now)
        self.ledger.status(token, key)
        return token, key

    def test_isolated_five_slots_read_only_and_no_reset(self):
        tokens = [self.activate(n) for n in range(5)]
        before = self.path.read_bytes()
        result = snapshot(self.path, self.xray, lambda: self.now)
        self.assertEqual(len(result["rows"]), 5)
        self.assertEqual(len(self.xray.calls), 5)
        self.assertEqual(len({tuple(c[1]) for c in self.xray.calls}), 5)
        for row in result["rows"]:
            self.assertEqual((row["uplink_bytes"], row["downlink_bytes"]), (123,456))
        for command, args in self.xray.calls:
            self.assertEqual(command, "statsquery")
            self.assertNotIn("reset", " ".join(args))
        for token, key in tokens:
            self.assertNotIn(token, json.dumps(result))
            self.assertNotIn(key, json.dumps(result))
        for email in identities(self.path,self.now).values():
            self.assertNotIn(email,json.dumps(result))
        self.assertEqual(before, self.path.read_bytes())

    def test_missing_and_failed_are_unknown(self):
        self.activate(0)
        self.xray.failure = True
        result = snapshot(self.path, self.xray, lambda: self.now)
        self.assertTrue(all(r["uplink_bytes"] is None for r in result["rows"]))
        self.assertEqual(len(self.xray.calls), 1)
        self.now += 31*86400
        self.xray.calls.clear()
        snapshot(self.path, self.xray, lambda: self.now)
        self.assertEqual(self.xray.calls, [])

    def test_duplicate_invitation_queries_once(self):
        self.activate(0, "a"*64)
        self.activate(1, "a"*64)
        snapshot(self.path, self.xray, lambda: self.now)
        self.assertEqual(len(self.xray.calls), 1)

    def test_strict_parser(self):
        email = "test@vpn.invalid"
        prefix = "user>>>"+email+">>>traffic>>>"
        good = [{"name":prefix+"uplink"},{"name":prefix+"downlink","value":"0"}]
        self.assertEqual(parse_counters(json.dumps({"stat":good}),email),{"uplink":0,"downlink":0})
        self.assertIsNone(parse_counters("{}",email))
        self.assertIsNone(parse_counters(json.dumps({"stat":good[:1]}),email))
        for bad in (good+good, [{"name":"other"}],
                    [{"name":prefix+"uplink","value":-1}],
                    [{"name":prefix+"uplink","value":True}]):
            with self.assertRaises(ValueError):
                parse_counters(json.dumps({"stat":bad}),email)

    def test_non_beta_members_not_queried(self):
        self.ledger.status("a"*64,self.ledger.issue(30))
        snapshot(self.path,self.xray,lambda:self.now)
        self.assertEqual(self.xray.calls,[])


if __name__ == "__main__":
    unittest.main()
