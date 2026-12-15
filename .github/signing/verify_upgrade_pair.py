"""Read-only preflight for replacing an actual distributed official APK."""
import argparse
import json
from pathlib import Path
import subprocess

from release_identity import CERTIFICATE, PACKAGE, verify


def compare(old, new):
    for identity in (old, new):
        if identity["package"] != PACKAGE:
            raise ValueError("not the permanent package")
        if identity["certificate_sha256"] != CERTIFICATE:
            raise ValueError("not the permanent certificate")
    if new["version_code"] <= old["version_code"]:
        raise ValueError("candidate versionCode must increase")
    if new["apk_sha256"] == old["apk_sha256"]:
        raise ValueError("candidate must differ from the previous APK")
    return {
        "apk_identity_preflight": "PASS",
        "package": PACKAGE,
        "certificate_sha256": CERTIFICATE,
        "old_version_code": old["version_code"],
        "new_version_code": new["version_code"],
        "old_apk_sha256": old["apk_sha256"],
        "new_apk_sha256": new["apk_sha256"],
        "physical_upgrade_verified": False,
        "live_subscription_verified": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("old", type=Path, help="Exact APK previously distributed to subscribers")
    parser.add_argument("new", type=Path, help="Signed release candidate")
    parser.add_argument("--tools", type=Path, required=True, help="Trusted Android SDK build-tools directory")
    args = parser.parse_args()
    try:
        result = compare(verify(args.old, args.tools), verify(args.new, args.tools))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print("APK_PAIR_PREFLIGHT_FAILED: " + type(error).__name__)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
