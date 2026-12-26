"""Validate exact Android provider identities before restoring signing keys."""
import argparse
import re
from pathlib import Path
import xml.etree.ElementTree as ET

PACKAGE = "com.joker.vpn.app"
ANDROID = "{http://schemas.android.com/apk/res/android}"
EXPECTED_PROVIDERS = {
    PACKAGE + ".androidx-startup": ("androidx.startup.InitializationProvider", "false"),
    PACKAGE + ".cache": ("androidx.core.content.FileProvider", "true"),
}
EXPECTED_AUTHORITIES = frozenset(EXPECTED_PROVIDERS)


def verify_manifest(text, allowed_network_configs=None):
    try:
        root = ET.fromstring(text)
    except ET.ParseError as error:
        raise ValueError("invalid manifest XML") from error
    if root.tag != "manifest" or root.attrib.get("package") != PACKAGE:
        raise ValueError("unrecognized manifest package")
    if root.get(ANDROID + "sharedUserId"):
        raise ValueError("shared user identity is not allowed")
    application = root.find("application")
    if application is None or application.get(ANDROID + "allowBackup") != "false":
        raise ValueError("application backup must be disabled")
    if application.get(ANDROID + "usesCleartextTraffic") != "false":
        raise ValueError("cleartext traffic must be disabled")
    allowed = allowed_network_configs or {"@xml/network_security_config"}
    if application.get(ANDROID + "networkSecurityConfig") not in allowed:
        raise ValueError("network security config must be pinned")
    providers = application.findall("provider")
    if not providers:
        raise ValueError("provider identity missing")
    authorities = []
    for provider in providers:
        raw = provider.get(ANDROID + "authorities", "")
        values = raw.split(";")
        if not raw or any(not value for value in values):
            raise ValueError("provider authority missing")
        authorities.extend(values)
    if len(authorities) != len(set(authorities)):
        raise ValueError("duplicate provider authority")
    if any(not value.startswith(PACKAGE + ".") for value in authorities):
        raise ValueError("provider authority is not package scoped")
    if frozenset(authorities) != EXPECTED_AUTHORITIES:
        raise ValueError("unexpected provider authority set")
    for provider in providers:
        authority = provider.get(ANDROID + "authorities")
        if authority not in EXPECTED_PROVIDERS:
            raise ValueError("provider must declare a single reviewed authority")
        name, grant_uri_permissions = EXPECTED_PROVIDERS[authority]
        if provider.get(ANDROID + "name") != name:
            raise ValueError("unexpected provider implementation")
        if provider.get(ANDROID + "exported") != "false":
            raise ValueError("provider must not be exported")
        if provider.get(ANDROID + "grantUriPermissions", "false") != grant_uri_permissions:
            raise ValueError("unexpected provider URI grant policy")
    return len(authorities)


def compiled_network_configs(resources_text):
    ids = set(re.findall(
        r"resource\s+(0x[0-9a-fA-F]+)\s+(?:(?:\S+:)?xml/)?network_security_config\b",
        resources_text,
    ))
    if len(ids) != 1:
        raise ValueError("network security resource missing or ambiguous")
    resource_id = next(iter(ids)).lower()
    return {
        "@xml/network_security_config",
        "@" + resource_id,
        "@ref/" + resource_id,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--resources", type=Path)
    args = parser.parse_args()
    try:
        allowed = None if args.resources is None else compiled_network_configs(
            args.resources.read_text(encoding="utf-8"))
        count = verify_manifest(args.manifest.read_text(encoding="utf-8"), allowed)
    except (OSError, ValueError) as error:
        safe = {
            "invalid manifest XML", "unrecognized manifest package",
            "shared user identity is not allowed", "application backup must be disabled",
            "cleartext traffic must be disabled", "network security config must be pinned",
            "network security resource missing or ambiguous",
            "provider identity missing",
            "provider authority missing", "duplicate provider authority",
            "provider authority is not package scoped", "unexpected provider authority set",
            "provider must declare a single reviewed authority",
            "unexpected provider implementation", "provider must not be exported",
            "unexpected provider URI grant policy",
        }
        reason = str(error) if isinstance(error, ValueError) and str(error) in safe else type(error).__name__
        print("MANIFEST_IDENTITY_FAILED: " + reason)
        return 1
    print(f"Manifest provider identities verified: {count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
