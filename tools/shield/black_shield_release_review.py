"""Offline release review checklist. No deployment or automatic approval."""
import unittest

CHECKS = (
    "signed_build_verified",
    "physical_android_test",
    "subscription_retained_after_update",
    "subscription_retained_after_restart",
    "dns_privacy_verified",
    "traffic_privacy_verified",
    "rollback_verified",
    "seven_day_observation_complete",
    "scheduled_trials_reviewed",
    "reliability_target_reviewed",
)

def review(evidence):
    if type(evidence) is not dict or set(evidence) != set(CHECKS):
        raise ValueError("invalid evidence schema")
    if any(v is not None and type(v) is not bool for v in evidence.values()):
        raise ValueError("invalid evidence state")
    failed = [k for k in CHECKS if evidence[k] is False]
    missing = [k for k in CHECKS if evidence[k] is None]
    return {
        "failed": failed,
        "missing": missing,
        "status": "blocked" if failed or missing else "eligible_for_manual_review",
        "release_authorized": False,
    }

class ReviewTests(unittest.TestCase):
    def test_all_unknown(self):
        r = review(dict.fromkeys(CHECKS))
        self.assertEqual(r["missing"], list(CHECKS))
        self.assertEqual(r["status"], "blocked")

    def test_each_missing_or_failed_blocks(self):
        for key in CHECKS:
            for value in (False, None):
                with self.subTest(key=key, value=value):
                    e = dict.fromkeys(CHECKS, True)
                    e[key] = value
                    self.assertEqual(review(e)["status"], "blocked")
                    self.assertFalse(review(e)["release_authorized"])

    def test_all_confirmed_still_requires_manual_review(self):
        r = review(dict.fromkeys(CHECKS, True))
        self.assertEqual(r["status"], "eligible_for_manual_review")
        self.assertFalse(r["release_authorized"])

    def test_invalid_values(self):
        for value in (0, 1, "true", [], {}):
            e = dict.fromkeys(CHECKS, True)
            e[CHECKS[0]] = value
            with self.assertRaises(ValueError):
                review(e)

    def test_invalid_schema(self):
        for e in ({}, {**dict.fromkeys(CHECKS, True), "extra": True}, []):
            with self.assertRaises(ValueError):
                review(e)

if __name__ == "__main__":
    unittest.main()
