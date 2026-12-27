"""Validate the permanent beta Android network-security policy."""
import argparse
from pathlib import Path
import xml.etree.ElementTree as ET


def verify_network_security(text: str) -> None:
    try:
        root = ET.fromstring(text)
    except ET.ParseError as error:
        raise ValueError("invalid network security XML") from error
    if root.tag != "network-security-config":
        raise ValueError("invalid network security root")
    children = list(root)
    if len(children) != 1 or children[0].tag != "base-config":
        raise ValueError("unexpected network security rules")
    base = children[0]
    if base.get("cleartextTrafficPermitted") != "false":
        raise ValueError("cleartext traffic must be disabled")
    anchors = base.findall("trust-anchors")
    if len(anchors) != 1 or len(list(base)) != 1:
        raise ValueError("unexpected trust configuration")
    certificates = list(anchors[0])
    if len(certificates) != 1 or certificates[0].tag != "certificates":
        raise ValueError("unexpected trust anchors")
    if certificates[0].attrib != {"src": "system"}:
        raise ValueError("only system certificates are allowed")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    args = parser.parse_args()
    try:
        verify_network_security(args.config.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError) as error:
        reason = str(error) if isinstance(error, ValueError) else type(error).__name__
        print("NETWORK_SECURITY_FAILED: " + reason)
        return 1
    print("Network security policy verified: cleartext disabled, system CA only.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
