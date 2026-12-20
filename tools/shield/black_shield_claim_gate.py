"""Fail-closed review of evidence for limited network-resilience claims.

This module is offline only.  It performs no probes and never authorizes release.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
import re
import unittest

BUILD_RE = re.compile(r"^[0-9a-f]{64}$")
ALLOWED_REGIONS = {"RU", "CN"}
ALLOWED_TRANSPORTS = {"wifi", "cellular"}
REQUIRED_DAYS = 7
REQUIRED_ATTEMPTS_PER_NETWORK = 100
TARGET_SUCCESS_RATE = 0.99


def _day(value: str):
    if not isinstance(value, str) or not value.endswith("Z"):
        raise ValueError("observed_at must be UTC ISO-8601")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise ValueError("invalid observed_at") from exc
    if parsed.tzinfo != timezone.utc:
        raise ValueError("observed_at must be UTC")
    return parsed.date()


def review(records, *, signed_build_verified: bool):
    """Return a conservative, scoped claim review for scheduled device trials."""
    if type(signed_build_verified) is not bool or not isinstance(records, list):
        raise ValueError("invalid review input")
    required = {
        "build_sha256", "region", "network_id", "transport", "observed_at",
        "scheduled", "tunnel_ok", "control_ok", "privacy_ok", "subscription_ok",
    }
    grouped = defaultdict(list)
    builds = set()
    for row in records:
        if type(row) is not dict or set(row) != required:
            raise ValueError("invalid record schema")
        build = row["build_sha256"]
        region = row["region"]
        network = row["network_id"]
        transport = row["transport"]
        if not isinstance(build, str) or not BUILD_RE.fullmatch(build):
            raise ValueError("invalid build hash")
        if region not in ALLOWED_REGIONS or transport not in ALLOWED_TRANSPORTS:
            raise ValueError("unsupported trial scope")
        if not isinstance(network, str) or not network or len(network) > 64:
            raise ValueError("invalid pseudonymous network id")
        for field in ("scheduled", "tunnel_ok", "control_ok", "privacy_ok", "subscription_ok"):
            if row[field] is not None and type(row[field]) is not bool:
                raise ValueError("invalid evidence state")
        builds.add(build)
        grouped[(region, network, transport)].append((row, _day(row["observed_at"])))

    blockers = []
    if not signed_build_verified:
        blockers.append("signed_build_not_verified")
    if len(builds) != 1:
        blockers.append("candidate_build_not_unique")
    per_network = {}
    regions = defaultdict(set)
    for key, rows in sorted(grouped.items()):
        scheduled = [item for item in rows if item[0]["scheduled"] is True]
        incomplete = sum(any(item[0][f] is None for f in ("tunnel_ok", "control_ok", "privacy_ok", "subscription_ok")) for item in scheduled)
        complete = [item for item in scheduled if all(item[0][f] is not None for f in ("tunnel_ok", "control_ok", "privacy_ok", "subscription_ok"))]
        successes = sum(all(item[0][f] is True for f in ("tunnel_ok", "control_ok", "privacy_ok", "subscription_ok")) for item in complete)
        failures = len(complete) - successes
        days = len({item[1] for item in scheduled})
        rate = successes / len(complete) if complete else None
        per_network["/".join(key)] = {
            "scheduled": len(scheduled), "complete": len(complete),
            "incomplete": incomplete, "failures": failures, "days": days,
            "observed_success_rate": rate,
        }
        if (len(scheduled) < REQUIRED_ATTEMPTS_PER_NETWORK or days < REQUIRED_DAYS or
                incomplete or failures or rate is None or rate < TARGET_SUCCESS_RATE):
            blockers.append("network_threshold_not_met:" + "/".join(key))
        else:
            regions[key[0]].add((key[1], key[2]))

    for region in sorted(ALLOWED_REGIONS):
        transports = {transport for _, transport in regions[region]}
        networks = {network for network, _ in regions[region]}
        if len(networks) < 2 or transports != ALLOWED_TRANSPORTS:
            blockers.append("regional_diversity_not_met:" + region)

    eligible = not blockers
    return {
        "status": "eligible_for_limited_observed_claim" if eligible else "blocked",
        "claim_scope": "RU_and_CN_sampled_networks_during_named_trial" if eligible else None,
        "blockers": blockers,
        "per_network": per_network,
        "release_authorized": False,
        "universal_resistance_proven": False,
    }


class ClaimGateTests(unittest.TestCase):
    BUILD = "a" * 64

    @classmethod
    def evidence(cls):
        rows = []
        for region in ("RU", "CN"):
            for network, transport in (("n1", "wifi"), ("n2", "cellular")):
                for attempt in range(100):
                    day = attempt % 7 + 1
                    rows.append({
                        "build_sha256": cls.BUILD, "region": region,
                        "network_id": network, "transport": transport,
                        "observed_at": f"2026-12-{day:02d}T12:00:00Z",
                        "scheduled": True, "tunnel_ok": True, "control_ok": True,
                        "privacy_ok": True, "subscription_ok": True,
                    })
        return rows

    def test_complete_scoped_evidence_is_only_review_eligible(self):
        result = review(self.evidence(), signed_build_verified=True)
        self.assertEqual(result["status"], "eligible_for_limited_observed_claim")
        self.assertFalse(result["release_authorized"])
        self.assertFalse(result["universal_resistance_proven"])

    def test_each_region_is_independent(self):
        rows = [r for r in self.evidence() if r["region"] == "RU"]
        result = review(rows, signed_build_verified=True)
        self.assertIn("regional_diversity_not_met:CN", result["blockers"])

    def test_failure_incomplete_mixed_build_and_unsigned_block(self):
        mutations = (
            ("tunnel_ok", False, "network_threshold_not_met"),
            ("privacy_ok", None, "network_threshold_not_met"),
            ("build_sha256", "b" * 64, "candidate_build_not_unique"),
        )
        for field, value, blocker in mutations:
            with self.subTest(field=field):
                rows = self.evidence()
                rows[0][field] = value
                result = review(rows, signed_build_verified=True)
                self.assertEqual(result["status"], "blocked")
                self.assertTrue(any(item.startswith(blocker) for item in result["blockers"]))
        self.assertIn("signed_build_not_verified", review(self.evidence(), signed_build_verified=False)["blockers"])

    def test_missing_days_and_attempts_block(self):
        rows = [r for r in self.evidence() if r["observed_at"].startswith("2026-12-01")]
        result = review(rows, signed_build_verified=True)
        self.assertTrue(any(item.startswith("network_threshold_not_met") for item in result["blockers"]))

    def test_invalid_or_secret_prone_schema_is_rejected(self):
        bad = self.evidence()[0]
        for field, value in (("build_sha256", "short"), ("region", "US"), ("network_id", ""), ("tunnel_ok", 1)):
            with self.subTest(field=field):
                row = dict(bad)
                row[field] = value
                with self.assertRaises(ValueError):
                    review([row], signed_build_verified=True)
        row = dict(bad, endpoint_ip="203.0.113.1")
        with self.assertRaises(ValueError):
            review([row], signed_build_verified=True)


if __name__ == "__main__":
    unittest.main()
