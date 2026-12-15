from pathlib import Path
import tempfile
import unittest

from support_inbox import Inbox
from support_alerts import AlertJournal, read_events, scan, MAX_EVENTS
from test_support_inbox import REPORT


class AlertTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.now = 1800000000
        self.inbox = Inbox(self.root / "inbox.sqlite3", clock=lambda: self.now)
        self.path = self.root / "alerts.sqlite3"
        self.a, self.b = "a"*64, "b"*64

    def scan(self):
        return scan(self.inbox.path, self.path, self.now)

    def test_persistent_deduplication_and_clear(self):
        self.assertEqual(self.scan(), [])
        self.inbox.submit(REPORT, self.a)
        self.assertEqual(self.scan(), [])
        ticket = self.inbox.submit(REPORT, self.b)
        self.assertEqual(self.scan()[0]["kind"], "possible_incident")
        self.assertEqual(self.scan(), [])
        self.now += 60
        self.assertEqual(self.scan(), [])
        self.inbox.resolve(ticket)
        self.assertEqual(self.scan()[0]["kind"], "below_threshold")
        self.assertEqual(self.scan(), [])
        self.assertEqual(len(read_events(self.path)), 2)

    def test_reminder_and_clock_rollback(self):
        journal = AlertJournal(self.path)
        summary = {"counts":{"CONNECTION":2,"SPEED":0,"SUBSCRIPTION":0}}
        self.assertEqual(journal.observe(summary,self.now)[0]["kind"], "possible_incident")
        self.assertEqual(journal.observe(summary,self.now+3599), [])
        self.assertEqual(journal.observe(summary,self.now+3600)[0]["kind"], "still_reported")
        with self.assertRaises(ValueError):
            journal.observe(summary,self.now)
        self.assertEqual(len(read_events(self.path)),2)

    def test_unavailable_inbox_preserves_journal(self):
        self.inbox.submit(REPORT,self.a)
        self.inbox.submit(REPORT,self.b)
        self.scan()
        before = self.path.read_bytes()
        self.inbox.path.unlink()
        with self.assertRaises(Exception):
            self.scan()
        self.assertEqual(self.path.read_bytes(),before)

    def test_only_aggregate_data_and_bounded_history(self):
        journal = AlertJournal(self.path)
        for i in range(MAX_EVENTS+5):
            journal.observe({"counts":{"CONNECTION":2 if i%2==0 else 0,"SPEED":0,"SUBSCRIPTION":0}},self.now+i)
        events = read_events(self.path,MAX_EVENTS)
        self.assertEqual(len(events),MAX_EVENTS)
        self.assertEqual(set(events[0]),{"category","kind","created","affected"})
        self.assertNotIn(self.a,str(events))

    def test_reject_unsafe_journal(self):
        AlertJournal(self.path)
        self.path.chmod(0o644)
        with self.assertRaises(PermissionError):
            AlertJournal(self.path)
