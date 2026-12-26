import unittest

from signing_policy import verify_policy


class SigningPolicyTest(unittest.TestCase):
    def test_unsigned_review_can_keep_features_disabled(self):
        verify_policy(False, False, False)

    def test_unsigned_review_can_exercise_recovery_and_routing(self):
        verify_policy(False, True, True)

    def test_approved_signing_requires_routing(self):
        with self.assertRaisesRegex(ValueError, "five-user routing is required"):
            verify_policy(True, False, False)

    def test_approved_signing_rejects_unaccepted_self_recovery(self):
        with self.assertRaisesRegex(ValueError, "self recovery requires recorded staging acceptance"):
            verify_policy(True, True, True)

    def test_approved_signing_accepts_routing_with_recovery_disabled(self):
        verify_policy(True, True, False)


if __name__ == "__main__":
    unittest.main()
