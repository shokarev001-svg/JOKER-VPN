import unittest

from signing_policy import verify_policy


class SigningPolicyTest(unittest.TestCase):
    def test_unsigned_review_can_keep_routing_disabled(self):
        verify_policy(False, False)

    def test_unsigned_review_can_enable_routing(self):
        verify_policy(False, True)

    def test_approved_signing_requires_routing(self):
        with self.assertRaisesRegex(ValueError, "five-user routing is required"):
            verify_policy(True, False)

    def test_approved_signing_accepts_routing(self):
        verify_policy(True, True)


if __name__ == "__main__":
    unittest.main()
