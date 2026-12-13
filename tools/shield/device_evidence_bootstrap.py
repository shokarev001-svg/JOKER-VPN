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


# Compatibility with the previously verified isolated ARM64 test APK.
# This is not a statement about the APK installed on a particular phone.
STABLE_TEST_PACKAGE = "com.joker.vpn.shieldtest.stable"
STABLE_TEST_BASELINE = 4000754
STABLE_TEST_SIGNER = "d6d80b8075d9918ee072ed0345891d21cb2bdabdea00793491a1ebe3b85cdc68"


def check_stable_test_update(badging, certificate_report):
    packages = re.findall(r"^package: name='([^']+)' versionCode='([0-9]+)' versionName='([^']+)'", badging, re.M)
    if len(packages) != 1:
        raise ValueError("ambiguous package identity")
    package, version, name = packages[0]
    if package != STABLE_TEST_PACKAGE or int(version) <= STABLE_TEST_BASELINE:
        raise ValueError("incompatible stable test package or version")
    abi = re.findall(r"^native-code:\s*(.*?)\s*$", badging, re.M)
    if abi != ["'arm64-v8a'"]:
        raise ValueError("unexpected ABI")
    counts = re.findall(r"^\s*Number of signers:\s*(\d+)\s*$", certificate_report, re.M)
    digests = re.findall(r"^.*?certificate SHA-256 digest:\s*([0-9a-fA-F]{64})\s*$", certificate_report, re.M)
    if counts != ["1"] or len(digests) != 1 or digests[0].lower() != STABLE_TEST_SIGNER:
        raise ValueError("incompatible test signer")
    return {"package": package, "version_code": int(version), "version_name": name}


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
