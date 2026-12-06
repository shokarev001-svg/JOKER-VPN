from pathlib import Path
import tempfile
import unittest

from support_inbox import Inbox
from test_support_inbox import REPORT


class ReplyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.inbox = Inbox(Path(self.temp.name) / "inbox.sqlite3")
        self.owner = "a"*64
        self.ticket = self.inbox.submit(REPORT,self.owner)

    def test_owner_only_and_update(self):
        self.assertTrue(self.inbox.set_reply(self.ticket,"INVESTIGATING"))
        self.assertEqual(self.inbox.ticket_reply(self.ticket,self.owner),"INVESTIGATING")
        self.assertIsNone(self.inbox.ticket_reply(self.ticket,"b"*64))
        self.assertTrue(self.inbox.set_reply(self.ticket,"RETRY_TEST"))
        self.assertEqual(self.inbox.ticket_reply(self.ticket,self.owner),"RETRY_TEST")

    def test_invalid_and_anonymous(self):
        with self.assertRaises(ValueError):
            self.inbox.set_reply(self.ticket,"arbitrary secret")
        anonymous = self.inbox.submit(REPORT)
        self.assertFalse(self.inbox.set_reply(anonymous,"INVESTIGATING"))
        self.assertFalse(self.inbox.set_reply("0"*24,"INVESTIGATING"))

    def test_closed_ticket_preserves_reply(self):
        self.inbox.set_reply(self.ticket,"CHECK_CONNECTION")
        self.inbox.resolve(self.ticket)
        self.assertFalse(self.inbox.set_reply(self.ticket,"RETRY_TEST"))
        self.assertEqual(self.inbox.ticket_reply(self.ticket,self.owner),"CHECK_CONNECTION")
