import unittest
from trial_policy import evaluate_trial, TRIAL_SECONDS, TRIAL_BYTES, TRIAL_RATE_BPS

class TrialPolicyTests(unittest.TestCase):
    def decision(self, **kw):
        return evaluate_trial(**({"started_at":1000,"now":1000,"uploaded_bytes":0,"downloaded_bytes":0} | kw))

    def test_initial_limits(self):
        d = self.decision()
        self.assertTrue(d.allowed)
        self.assertEqual((d.remaining_seconds,d.remaining_bytes,d.max_rate_bps),
                         (259200,1000000000,2000000))

    def test_bidirectional_quota(self):
        d = self.decision(uploaded_bytes=100000000,downloaded_bytes=899999999)
        self.assertTrue(d.allowed)
        self.assertEqual(d.remaining_bytes,1)
        for down in (900000000,1000000000):
            d = self.decision(uploaded_bytes=100000000,downloaded_bytes=down)
            self.assertFalse(d.allowed)
            self.assertEqual((d.reason,d.remaining_bytes,d.max_rate_bps),("quota_exhausted",0,0))

    def test_expiry_boundary(self):
        self.assertTrue(self.decision(now=1000+TRIAL_SECONDS-1).allowed)
        d = self.decision(now=1000+TRIAL_SECONDS)
        self.assertFalse(d.allowed)
        self.assertEqual((d.reason,d.remaining_seconds,d.max_rate_bps),("expired",0,0))

    def test_invalid_telemetry(self):
        for kwargs in ({"now":999},{"uploaded_bytes":-1},{"downloaded_bytes":True},{"now":1000.5}):
            with self.assertRaises(ValueError):
                self.decision(**kwargs)

    def test_limits_are_decimal(self):
        self.assertEqual(TRIAL_BYTES,10**9)
        self.assertEqual(TRIAL_RATE_BPS,2*10**6)
