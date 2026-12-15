from pathlib import Path
import sqlite3
import tempfile
import unittest

from support_inbox import Inbox
from support_incidents import read_summary, render_incidents
from test_support_inbox import REPORT


class SupportIncidentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.now = 1800000000
        self.inbox = Inbox(Path(self.temp.name) / "inbox.sqlite3", clock=lambda: self.now)
        self.a, self.b = "a" * 64, "b" * 64

    def summary(self):
        return read_summary(self.inbox.path, self.now)

    def test_duplicates_and_unauthenticated_reports_do_not_trigger(self):
        for _ in range(3):
            self.inbox.submit(REPORT, self.a)
        self.inbox.submit(REPORT)
        self.assertEqual(self.summary()["counts"]["CONNECTION"], 1)
        self.assertEqual(self.summary()["signals"], [])

    def test_distinct_owners_trigger_and_resolving_clears(self):
        self.inbox.submit(REPORT, self.a)
        ticket = self.inbox.submit(REPORT, self.b)
        self.assertEqual(self.summary()["signals"], ["CONNECTION"])
        self.assertFalse(self.summary()["outage_confirmed"])
        self.assertNotIn(self.a, str(self.summary()))
        self.assertNotIn(ticket, str(self.summary()))
        self.assertIn("Возможный общий сбой", render_incidents(self.inbox))
        self.inbox.resolve(ticket)
        self.assertEqual(self.summary()["signals"], [])

    def test_categories_separate_and_old_or_future_excluded(self):
        self.inbox.submit(REPORT, self.a)
        self.inbox.submit(dict(REPORT, problem="SPEED"), self.b)
        self.assertEqual(self.summary()["signals"], [])
        self.inbox.submit(REPORT, self.b)
        self.assertEqual(self.summary()["signals"], ["CONNECTION"])
        self.now -= 1
        self.assertEqual(self.summary()["counts"]["CONNECTION"], 0)
        self.now += 1801
        self.assertEqual(self.summary()["counts"]["CONNECTION"], 0)

    def test_read_only_and_missing_not_created(self):
        self.inbox.submit(REPORT, self.a)
        before = self.inbox.path.read_bytes()
        self.summary()
        self.assertEqual(self.inbox.path.read_bytes(), before)
        missing = self.inbox.path.with_name("missing.sqlite3")
        with self.assertRaises(sqlite3.Error):
            read_summary(missing, self.now)
        self.assertFalse(missing.exists())

    def test_unknown_category_not_misclassified(self):
        self.inbox.submit(dict(REPORT, problem="OTHER"), self.a)
        self.inbox.submit(dict(REPORT, problem="OTHER"), self.b)
        self.assertEqual(self.summary()["signals"], [])
