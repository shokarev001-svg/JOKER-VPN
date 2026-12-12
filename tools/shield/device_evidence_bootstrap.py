"""Check a downloaded CI archive digest and create an untested device record.

The expected digest and build IDs must come from an independently checked
GitHub Actions run. A matching archive does not prove APK signer identity,
package identity, tunnel operation, or approval to install or release.
"""
import argparse
import hashlib
import hmac
import json
import re
import sys
from pathlib import Path

from device_evidence_gate import REQUIRED, evaluate


def bootstrap(archive, expected, source_sha, ci_run_id, artifact_id):
    if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise ValueError("invalid expected archive digest")
    report = {
        "source_sha": source_sha,
        "ci_run_id": ci_run_id,
        "artifact_id": artifact_id,
        "cases": [{"id": case, "status": "NOT_RUN"} for case in sorted(REQUIRED)],
    }
    state = evaluate(report)
    if state["record_complete"] or state["evidence_authenticated"] or state["release_approved"]:
        raise ValueError("unexpected initial evidence state")
    digest = hashlib.sha256()
    with Path(archive).open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    if not hmac.compare_digest(digest.hexdigest(), expected):
        raise ValueError("archive digest mismatch")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive")
    parser.add_argument("--archive-sha256", required=True)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--ci-run-id", type=int, required=True)
    parser.add_argument("--artifact-id", type=int, required=True)
    args = parser.parse_args()
    try:
        report = bootstrap(args.archive, args.archive_sha256, args.source_sha,
                           args.ci_run_id, args.artifact_id)
    except (OSError, ValueError):
        print("Archive or build metadata verification failed; no record generated.",
              file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
