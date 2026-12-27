#!/usr/bin/env python3
"""Read-only Linux resource sampler. No network, identifiers, or traffic data."""
import argparse
import json
from pathlib import Path
import time
import unittest
from unittest.mock import patch


MAX_SAMPLE_INTERVAL_NS = 2_000_000_000


def cpu_counters(text):
    fields = text.splitlines()[0].split()
    if fields[0] != "cpu" or len(fields) < 9:
        raise ValueError("aggregate CPU counters unavailable")
    values = [int(x) for x in fields[1:9]]
    if any(x < 0 for x in values):
        raise ValueError("negative CPU counter")
    # Guest counters are already included in user/nice.
    return tuple(values)


def cpu_percent(before, after):
    delta = [b - a for a, b in zip(before, after)]
    total = sum(delta)
    if any(x < 0 for x in delta) or total <= 0:
        raise ValueError("CPU counters reset or did not advance")
    idle = delta[3] + delta[4]
    return round(100 * (total - idle) / total)


def memory_percent(text):
    values = {}
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if sep and key in ("MemTotal", "MemAvailable"):
            parts = value.split()
            if key in values or len(parts) != 2 or parts[1] != "kB":
                raise ValueError("invalid memory counter")
            values[key] = int(parts[0])
    total, available = values["MemTotal"], values["MemAvailable"]
    if total <= 0 or not 0 <= available <= total:
        raise ValueError("invalid available memory")
    return round(100 * (total - available) / total)


def sample():
    stat = Path("/proc/stat")
    started = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    before = cpu_counters(stat.read_text())
    time.sleep(1)
    after = cpu_counters(stat.read_text())
    memory = memory_percent(Path("/proc/meminfo").read_text())
    # Use boot time for the measurement window so suspension counts as a delay.
    # Keep the exported clock unchanged for existing consumers.
    measured_at = time.monotonic_ns()
    elapsed = time.clock_gettime_ns(time.CLOCK_BOOTTIME) - started
    if not 0 < elapsed <= MAX_SAMPLE_INTERVAL_NS:
        raise ValueError("resource sampling interval invalid")
    return {"schema": 1, "monotonic_ms": measured_at // 1_000_000,
            "cpu_percent": cpu_percent(before, after), "memory_percent": memory}


def safe_sample(sampler=sample):
    """Return a stable, private result when the platform blocks procfs reads."""
    try:
        return sampler(), 0
    except (OSError, ValueError, KeyError, IndexError):
        return {"schema": 1, "error": "resource_sample_unavailable"}, 1


class SampleTests(unittest.TestCase):
    def test_cpu(self):
        before = cpu_counters("cpu 100 0 20 1000 5 0 0 0 10 0")
        after = cpu_counters("cpu 130 0 20 1070 5 0 0 0 20 0")
        self.assertEqual(cpu_percent(before, after), 30)

    def test_reset(self):
        before = (10,) * 8
        with self.assertRaises(ValueError):
            cpu_percent(before, (9,) * 8)
        with self.assertRaises(ValueError):
            cpu_percent(before, before)

    def test_memory(self):
        self.assertEqual(memory_percent("MemTotal: 1000 kB\nMemAvailable: 250 kB"), 75)
        self.assertEqual(memory_percent("MemTotal: 1000 kB\nMemAvailable: 1000 kB"), 0)

    def test_bad_memory(self):
        for text in ("MemTotal: 0 kB\nMemAvailable: 0 kB",
                     "MemTotal: 100 kB\nMemAvailable: 101 kB",
                     "MemTotal: 100 kB\nMemAvailable: -1 kB",
                     "MemTotal: 100 MB\nMemAvailable: 10 kB"):
            with self.assertRaises(ValueError):
                memory_percent(text)
        with self.assertRaises(KeyError):
            memory_percent("MemTotal: 100 kB")
        with self.assertRaises(ValueError):
            memory_percent("MemTotal: 100 kB\nMemTotal: 200 kB\nMemAvailable: 10 kB")

    def test_permission_denied_is_private_and_structured(self):
        def denied():
            raise PermissionError("sensitive platform path")
        payload, status = safe_sample(denied)
        self.assertEqual(status, 1)
        self.assertEqual(payload, {"schema": 1, "error": "resource_sample_unavailable"})
        self.assertNotIn("sensitive", json.dumps(payload))

    def test_delayed_sample_is_rejected_and_next_sample_recovers(self):
        before = "cpu 100 0 20 1000 5 0 0 0"
        after = "cpu 130 0 20 1070 5 0 0 0"
        memory = "MemTotal: 1000 kB\nMemAvailable: 250 kB"
        with (
            patch.object(Path, "read_text", side_effect=[before, after, memory] * 2),
            patch.object(time, "sleep"),
            patch.object(time, "monotonic_ns", return_value=9_000_000),
            patch.object(time, "clock_gettime_ns",
                         side_effect=[0, MAX_SAMPLE_INTERVAL_NS + 1,
                                      10_000_000_000, 10_000_000_000 + MAX_SAMPLE_INTERVAL_NS]),
        ):
            self.assertEqual(safe_sample(), ({"schema": 1, "error": "resource_sample_unavailable"}, 1))
            self.assertEqual(safe_sample(), ({"schema": 1, "monotonic_ms": 9,
                                              "cpu_percent": 30, "memory_percent": 75}, 0))

    def test_success_is_unchanged(self):
        expected = {"schema": 1, "monotonic_ms": 7, "cpu_percent": 12,
                    "memory_percent": 34}
        payload, status = safe_sample(lambda: expected)
        self.assertEqual(status, 0)
        self.assertEqual(payload, expected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        result = unittest.TextTestRunner().run(unittest.defaultTestLoader.loadTestsFromTestCase(SampleTests))
        return 0 if result.wasSuccessful() else 1
    payload, status = safe_sample()
    print(json.dumps(payload, sort_keys=True))
    return status


if __name__ == "__main__":
    raise SystemExit(main())
