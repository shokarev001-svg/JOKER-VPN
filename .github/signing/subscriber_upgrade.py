"""Offline preflight: verify an old and new official APK before subscriber rollout."""
import argparse
import json
from pathlib import Path
from release_identity import verify, PACKAGE, CERTIFICATE


def check_upgrade(previous, candidate):
    for identity in (previous, candidate):
        if identity["package"] != PACKAGE or identity["certificate_sha256"] != CERTIFICATE:
            raise ValueError("not a permanent JOKER VPN APK")
        if type(identity["version_code"]) is not int or identity["version_code"] <= 0:
            raise ValueError("invalid version code")
    if candidate["version_code"] <= previous["version_code"]:
        raise ValueError("candidate version must be newer")
    return {"package": PACKAGE, "previous_version_code": previous["version_code"],
            "candidate_version_code": candidate["version_code"],
            "apk_sha256": candidate["apk_sha256"],
            "package_signature_version_compatible": True,
            "device_upgrade_verified": False, "subscription_preserved_verified": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("previous", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--tools", type=Path, required=True)
    args = parser.parse_args()
    result = check_upgrade(verify(args.previous, args.tools), verify(args.candidate, args.tools))
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
