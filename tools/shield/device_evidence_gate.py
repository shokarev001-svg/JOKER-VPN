"""Offline completeness check for redacted Shield device acceptance records.
Does not authenticate evidence, verify a tunnel, deploy anything, or approve release.
"""
import json
import re
import sys

REQUIRED = frozenset([f"A{i:02}" for i in range(1, 19)] +
                     [f"R{i:02}" for i in range(1, 7)] +
                     [f"T{i:02}" for i in range(1, 11)])
STATUSES = {"PASS", "FAIL", "BLOCKED", "NOT_RUN"}

def evaluate(report):
    if not isinstance(report, dict) or set(report) != {
        "source_sha", "ci_run_id", "artifact_id", "cases"
    }:
        raise ValueError("invalid report fields")
    if not isinstance(report["source_sha"], str) or not re.fullmatch(
        r"[0-9a-f]{40}", report["source_sha"]
    ):
        raise ValueError("invalid source SHA")
    for field in ("ci_run_id", "artifact_id"):
        if type(report[field]) is not int or report[field] <= 0:
            raise ValueError("invalid CI identifier")
    cases = report["cases"]
    if not isinstance(cases, list) or len(cases) > len(REQUIRED):
        raise ValueError("invalid case list")
    seen = {}
    for case in cases:
        if not isinstance(case, dict) or set(case) != {"id", "status"}:
            raise ValueError("invalid case fields")
        case_id, status = case["id"], case["status"]
        if not isinstance(case_id, str) or case_id not in REQUIRED or case_id in seen:
            raise ValueError("unknown or duplicate case ID")
        if not isinstance(status, str) or status not in STATUSES:
            raise ValueError("invalid case status")
        seen[case_id] = status
    outstanding = sorted(case for case in REQUIRED if seen.get(case) != "PASS")
    return {"record_complete": not outstanding, "outstanding": outstanding,
            "evidence_authenticated": False, "release_approved": False}

def main():
    try:
        # Bounded input; no logs of raw reports or unrecognized fields.
        raw = sys.stdin.buffer.read(65537)
        if len(raw) > 65536:
            raise ValueError("report too large")
        def unique(pairs):
            obj = {}
            for key, value in pairs:
                if key in obj:
                    raise ValueError("duplicate JSON field")
                obj[key] = value
            return obj
        result = evaluate(json.loads(raw, object_pairs_hook=unique))
    except (ValueError, TypeError, RecursionError):
        print("Invalid acceptance record", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0 if result["record_complete"] else 1

if __name__ == "__main__":
    raise SystemExit(main())
