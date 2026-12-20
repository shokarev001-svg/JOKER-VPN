"""Offline, privacy-preserving summary of paired VPN reliability trials."""
import argparse
import json
import unittest

KEYS = ("both_pass", "baseline_only", "candidate_only", "both_fail", "incomplete")
MAX_COUNT = 1_000_000

def summarize(counts):
    if type(counts) is not dict or set(counts) != set(KEYS):
        raise ValueError("invalid count schema")
    if any(type(v) is not int or not 0 <= v <= MAX_COUNT for v in counts.values()):
        raise ValueError("invalid count")
    complete = sum(counts[k] for k in KEYS[:-1])
    total = complete + counts["incomplete"]
    baseline = counts["both_pass"] + counts["baseline_only"]
    candidate = counts["both_pass"] + counts["candidate_only"]
    return {
        "scheduled": total, "complete": complete,
        "incomplete": counts["incomplete"],
        "baseline_successes": baseline, "candidate_successes": candidate,
        "baseline_observed_rate": baseline / complete if complete else None,
        "candidate_observed_rate": candidate / complete if complete else None,
        "candidate_all_scheduled_lower_bound": candidate / total if total else None,
        "candidate_all_scheduled_upper_bound": (candidate + counts["incomplete"]) / total if total else None,
        "observed_99_percent_target": complete > 0 and candidate * 100 >= complete * 99,
        "release_claim": "not_established"
    }

class Tests(unittest.TestCase):
    def test_empty(self):
        r = summarize(dict.fromkeys(KEYS, 0))
        self.assertIsNone(r["candidate_observed_rate"])
        self.assertFalse(r["observed_99_percent_target"])
    def test_complete(self):
        r = summarize(dict(zip(KEYS, (80, 1, 19, 0, 0))))
        self.assertEqual(r["candidate_observed_rate"], .99)
        self.assertEqual(r["baseline_observed_rate"], .81)
        self.assertTrue(r["observed_99_percent_target"])
    def test_incomplete(self):
        r = summarize(dict(zip(KEYS, (90, 0, 0, 0, 10))))
        self.assertEqual(r["candidate_all_scheduled_lower_bound"], .9)
        self.assertEqual(r["candidate_all_scheduled_upper_bound"], 1)
        self.assertEqual(r["release_claim"], "not_established")
    def test_missing(self):
        with self.assertRaises(ValueError):
            summarize({})
    def test_bad_values(self):
        for bad in (-1, True, 1.5, "1", MAX_COUNT + 1):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                summarize({**dict.fromkeys(KEYS, 0), "both_pass": bad})
    def test_extra(self):
        with self.assertRaises(ValueError):
            summarize({**dict.fromkeys(KEYS, 0), "private": "not permitted"})
    def test_below_target(self):
        self.assertFalse(summarize(dict(zip(KEYS, (98, 2, 0, 0, 0))))["observed_99_percent_target"])

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--counts", help="JSON object of five aggregate counts for one network")
    args = parser.parse_args()
    if args.self_test:
        result = unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
        return 0 if result.wasSuccessful() else 1
    try:
        print(json.dumps(summarize(json.loads(args.counts or "")), sort_keys=True))
    except (ValueError, TypeError):
        parser.error("invalid aggregate counts")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
