from pathlib import Path
import sqlite3
import tempfile
import unittest

from admin_audit import read_actions, record_action, render_audit, MAX_EVENTS
from control_vouchers import issue_beta, DuplicateRequest
from server import Ledger
from support_inbox import Inbox
from test_support_inbox import REPORT


class AdminAuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.now = 1800000000
        self.ledger = Ledger(self.root/"ledger.sqlite3",clock=lambda:self.now)
        self.inbox = Inbox(self.root/"inbox.sqlite3",clock=lambda:self.now)

    def test_successful_actions_and_no_secret_fields(self):
        key = issue_beta(self.ledger.path,"a"*32,7,clock=lambda:self.now)
        with self.assertRaises(DuplicateRequest):
            issue_beta(self.ledger.path,"a"*32,7,clock=lambda:self.now)
        self.ledger.status("a"*64,key)
        self.assertTrue(self.ledger.rotate_profile(Ledger.digest("a"*64)))
        self.assertTrue(self.ledger.transfer_membership(Ledger.digest("a"*64),Ledger.digest("b"*64)))
        ticket = self.inbox.submit(REPORT,"c"*64)
        self.assertTrue(self.inbox.set_reply(ticket,"INVESTIGATING"))
        self.assertTrue(self.inbox.resolve(ticket))
        self.assertFalse(self.inbox.resolve(ticket))
        self.assertEqual({a for a,t in read_actions(self.ledger.path)},
                         {"BETA_KEY_ISSUED","PROFILE_ROTATED","MEMBERSHIP_TRANSFERRED"})
        self.assertEqual([a for a,t in read_actions(self.inbox.path)],["TICKET_RESOLVED","SUPPORT_REPLY"])
        html = render_audit(self.inbox.path,self.ledger.path)
        self.assertIn("Создан бета-ключ",html)
        for secret in (key,ticket,"a"*64,"b"*64):
            self.assertNotIn(secret,html)

    def test_audit_failure_rolls_back_mutation(self):
        ticket = self.inbox.submit(REPORT)
        with self.inbox.connect() as db:
            record_action(db,"TICKET_RESOLVED",self.now)
            db.execute("CREATE TRIGGER reject_audit BEFORE INSERT ON admin_audit BEGIN SELECT RAISE(ABORT,'fixture'); END")
        with self.assertRaises(sqlite3.Error):
            self.inbox.resolve(ticket)
        self.assertEqual(self.inbox.recent()[0]["status"],"new")

    def test_bounded_history_and_read_only_missing_db(self):
        with self.inbox.connect() as db:
            for i in range(MAX_EVENTS+2):
                record_action(db,"SUPPORT_REPLY",self.now+i)
        rows = read_actions(self.inbox.path,MAX_EVENTS)
        self.assertEqual(len(rows),MAX_EVENTS)
        self.assertEqual(rows[-1][1],self.now+2)
        missing = self.root/"missing.sqlite3"
        with self.assertRaises(sqlite3.Error):
            read_actions(missing)
        self.assertFalse(missing.exists())

    def test_failed_voucher_audit_rolls_back_issuance(self):
        with self.ledger.connect() as db:
            record_action(db,"BETA_KEY_ISSUED",self.now)
            db.execute("CREATE TRIGGER reject_audit BEFORE INSERT ON admin_audit BEGIN SELECT RAISE(ABORT,'fixture'); END")
        with self.assertRaises(sqlite3.Error):
            issue_beta(self.ledger.path,"b"*32,7,clock=lambda:self.now)
        with self.ledger.connect() as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM vouchers").fetchone()[0],0)
