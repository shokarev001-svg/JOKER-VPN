import concurrent.futures
import unittest
from api_admission_guard import AdmissionGuard

class GuardTests(unittest.TestCase):
    def setUp(self):
        self.now = 10.0
        self.guard = AdmissionGuard(global_limit=4, principal_limit=2,
                                    max_principals=3, window_seconds=10,
                                    clock=lambda: self.now)

    def test_principal_limit(self):
        self.assertTrue(self.guard.admit("a").allowed)
        self.assertTrue(self.guard.admit("a").allowed)
        self.assertEqual(self.guard.admit("a").reason, "principal_limit")
        self.assertTrue(self.guard.admit("b").allowed)

    def test_global_limit(self):
        for p in ["a", "a", "b", "b"]:
            self.assertTrue(self.guard.admit(p).allowed)
        self.assertEqual(self.guard.admit("c").reason, "global_limit")

    def test_capacity_limit(self):
        for p in ["a", "b", "c"]:
            self.assertTrue(self.guard.admit(p).allowed)
        self.assertEqual(self.guard.admit("d").reason, "capacity_limit")
        self.assertEqual(len(self.guard.counts), 3)
        self.assertTrue(self.guard.admit("a").allowed)

    def test_window_reset(self):
        self.guard.admit("a")
        self.guard.admit("a")
        self.now = 19.5
        self.assertEqual(self.guard.admit("a").retry_after, 1)
        self.now = 20
        self.assertTrue(self.guard.admit("a").allowed)
        self.assertEqual(self.guard.total, 1)

    def test_invalid_principal(self):
        for p in [None, "", "a b", "a" * 65, "a/b", "a\n"]:
            self.assertEqual(self.guard.admit(p).reason, "invalid_principal")
        self.assertEqual(self.guard.total, 0)
        self.assertEqual(len(self.guard.counts), 0)

    def test_clock_reversal(self):
        self.guard.admit("a")
        self.now = 9
        self.assertEqual(self.guard.admit("b").reason, "clock_invalid")
        self.assertEqual(self.guard.total, 1)

    def test_invalid_clock(self):
        for t in [float("nan"), float("inf"), -1, None]:
            self.now = t
            self.assertEqual(self.guard.admit("a").reason, "clock_invalid")

    def test_invalid_limits(self):
        for args in [{"global_limit": 0}, {"principal_limit": -1},
                     {"global_limit": 2, "principal_limit": 3},
                     {"max_principals": 100001}, {"window_seconds": True}]:
            with self.assertRaises(ValueError):
                AdmissionGuard(**args)

    def test_concurrent_requests(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = list(pool.map(self.guard.admit, ["a", "b"] * 100))
        self.assertEqual(sum(d.allowed for d in outcomes), 4)
        self.assertEqual(self.guard.total, 4)
        self.assertEqual(self.guard.counts, {"a": 2, "b": 2})

if __name__ == "__main__":
    unittest.main(verbosity=2)
