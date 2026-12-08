"""Verify the official APK using Android SDK tools and the pinned certificate."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

CERTIFICATE = "5294fbb0c2b0221418464f8e2a70ce3ec1908f5a2b18e9b7786f490cb494adf8"
PACKAGE = "com.joker.vpn.app"
MAX_APK = 512 * 1024 * 1024


def playstore_arm64_version(run_number):
    # Play Store adds its ABI offset to the signed workflow's Gradle versionCode.
    version = 4_000_000 + 100_000 + run_number
    if run_number < 1 or version >= 1_000_000_000:
        raise ValueError("unexpected official run number")
    return version


def apk_digest(path):
    if not path.is_file() or not 0 < path.stat().st_size <= MAX_APK:
        raise ValueError("invalid APK file size")
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def verify_outputs(signing, badging, expected_version=None):
    # Build Tools 37 uses "V3.0 Signer:"; older versions use "Signer #1".
    # Require exactly one certificate digest, with an explicit supported label.
    lines = [line.strip() for line in signing.splitlines()
             if "certificate SHA-256 digest:" in line]
    if len(lines) != 1:
        raise ValueError("unrecognized APK signing certificate")
    signer = re.fullmatch(
        r"(?:Signer #1|V3\.0 Signer:) certificate SHA-256 digest: ([0-9a-fA-F]{64})",
        lines[0])
    if not signer or signer.group(1).lower() != CERTIFICATE:
        raise ValueError("unrecognized APK signing certificate")
    counts = re.findall(r"^Number of signers: ([0-9]+)\s*$", signing, re.M)
    if counts and counts != ["1"]:
        raise ValueError("unexpected number of APK signers")
    # Require v2 or newer whole-file signature; v1 alone is not accepted.
    if not re.search(r"^Verified using v[234](?:\.1)? scheme .*: true\s*$", signing, re.M):
        raise ValueError("modern APK signature required")
    return verify_badging(badging, expected_version)


def verify_badging(badging, expected_version=None):
    packages = re.findall(r"^package: name='([^']+)' versionCode='([0-9]+)'", badging, re.M)
    if len(packages) != 1 or packages[0][0] != PACKAGE:
        raise ValueError("unrecognized package")
    if re.search(r"^application-debuggable\b", badging, re.M):
        raise ValueError("debuggable APK not accepted")
    version = int(packages[0][1])
    if not 100000 < version < 1000000000:
        raise ValueError("unexpected official version code")
    if expected_version is not None and version != expected_version:
        raise ValueError("APK version does not match expected build")
    return version


def verify(apk, tools, expected_version=None):
    apk = apk.resolve()
    before = apk_digest(apk)
    sign = subprocess.check_output([str((tools / "apksigner").resolve()), "verify", "--verbose", "--print-certs", str(apk)],
                                   text=True, timeout=120, stderr=subprocess.PIPE)
    badging = subprocess.check_output([str((tools / "aapt2").resolve()), "dump", "badging", str(apk)],
                                     text=True, timeout=30, stderr=subprocess.PIPE)
    version = verify_outputs(sign, badging, expected_version)
    after = apk_digest(apk)
    if before != after:
        raise ValueError("APK changed during verification")
    return {"package": PACKAGE, "version_code": version, "certificate_sha256": CERTIFICATE,
            "apk_sha256": after, "apk_bytes": apk.stat().st_size}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", type=Path)
    parser.add_argument("--tools", type=Path, required=True, help="Trusted Android SDK build-tools directory")
    parser.add_argument("--source-commit", help="Build provenance label, not a cryptographic source proof")
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--expected-version", type=int, help="Require the exact intended versionCode")
    args = parser.parse_args()
    try:
        if args.source_commit and not re.fullmatch(r"[a-f0-9]{40}", args.source_commit):
            raise ValueError("invalid source commit")
        result = verify(args.apk, args.tools, args.expected_version)
        if args.source_commit:
            result["source_commit"] = args.source_commit
        if args.manifest:
            with args.manifest.open("x", encoding="utf-8") as output:
                json.dump(result, output, indent=2, sort_keys=True)
                output.write("\n")
        print(json.dumps(result, sort_keys=True))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        # Only known, non-sensitive verification reasons may be printed.
        safe_reasons = {"unrecognized APK signing certificate", "unexpected number of APK signers",
                        "modern APK signature required", "unrecognized package",
                        "debuggable APK not accepted", "unexpected official version code",
                        "APK version does not match expected build", "APK changed during verification",
                        "invalid APK file size", "invalid source commit"}
        reason = str(error) if isinstance(error, ValueError) and str(error) in safe_reasons else type(error).__name__
        print("APK_VERIFICATION_FAILED: " + reason)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
