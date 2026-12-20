#!/usr/bin/env python3
"""Offline provenance and exact-set gate for five-user beta app exclusions."""
import argparse
import datetime
import json
from pathlib import Path
import re
import unittest
from urllib.parse import parse_qs, urlparse

EXPECTED = {
    "gosuslugi": ("ru.rostel", "play.google.com"),
    "sberbank_online": ("ru.sberbankmobile", "www.rustore.ru"),
    "avito": ("com.avito.android", "www.rustore.ru"),
}
FORBIDDEN = {"com.google.android.youtube", "org.telegram.messenger"}
PACKAGE_RE = re.compile(r'get\(\)\s*=\s*setOf\(([^)]*)\)')
STRING_RE = re.compile(r'"([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+)"')


def source_package(url):
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.username or parsed.password or parsed.port:
        raise ValueError("unsafe source URL")
    if parsed.hostname == "play.google.com":
        ids = parse_qs(parsed.query).get("id", [])
        return ids[0] if len(ids) == 1 else None
    if parsed.hostname == "www.rustore.ru":
        match = re.fullmatch(r"/catalog/app/([A-Za-z0-9_.]+)", parsed.path.rstrip("/"))
        return match.group(1) if match else None
    raise ValueError("unapproved source host")


def check(manifest, kotlin):
    if type(manifest) is not dict or set(manifest) != {"schema", "verified_at_utc", "apps"}:
        raise ValueError("invalid manifest schema")
    if manifest["schema"] != 1 or not isinstance(manifest["apps"], list):
        raise ValueError("invalid manifest")
    try:
        verified = datetime.datetime.fromisoformat(
            manifest["verified_at_utc"].removesuffix("Z") + "+00:00")
    except (AttributeError, TypeError, ValueError) as exc:
        raise ValueError("invalid verification time") from exc
    if not manifest["verified_at_utc"].endswith("Z") or verified.tzinfo != datetime.timezone.utc:
        raise ValueError("verification time must be UTC")
    actual = {}
    for app in manifest["apps"]:
        if type(app) is not dict or set(app) != {"name", "package", "source"}:
            raise ValueError("invalid app record")
        name, package, host = app["name"], app["package"], urlparse(app["source"]).hostname
        if name in actual or EXPECTED.get(name) != (package, host):
            raise ValueError("unexpected or duplicate app")
        if source_package(app["source"]) != package:
            raise ValueError("source does not identify package")
        actual[name] = package
    packages = set(actual.values())
    if set(actual) != set(EXPECTED) or packages & FORBIDDEN:
        raise ValueError("exclusion allowlist mismatch")
    match = PACKAGE_RE.search(kotlin)
    if not match or set(STRING_RE.findall(match.group(1))) != packages:
        raise ValueError("Kotlin defaults differ from verified allowlist")
    return {
        "status": "match",
        "packages": sorted(packages),
        "unexpected_exclusions": [],
        "physical_device_verified": False,
        "vpn_tunnel_verified": False,
    }


class Tests(unittest.TestCase):
    def manifest(self):
        return {
            "schema": 1, "verified_at_utc": "2026-12-20T17:16:00Z",
            "apps": [
                {"name": name, "package": package,
                 "source": (f"https://play.google.com/store/apps/details?id={package}"
                            if host == "play.google.com"
                            else f"https://www.rustore.ru/catalog/app/{package}")}
                for name, (package, host) in EXPECTED.items()
            ],
        }

    def kotlin(self):
        values = ", ".join(f'"{package}"' for package, _ in EXPECTED.values())
        return f"val packages: Set<String> get() = setOf({values})"

    def test_exact_verified_set_matches(self):
        result = check(self.manifest(), self.kotlin())
        self.assertEqual(result["status"], "match")
        self.assertFalse(result["physical_device_verified"])
        self.assertFalse(result["vpn_tunnel_verified"])

    def test_extra_or_forbidden_package_fails(self):
        for package in ("test.extra", "com.google.android.youtube", "org.telegram.messenger"):
            manifest = self.manifest()
            manifest["apps"].append({"name": "extra", "package": package,
                                     "source": f"https://www.rustore.ru/catalog/app/{package}"})
            with self.assertRaises(ValueError):
                check(manifest, self.kotlin())

    def test_wrong_package_source_or_host_fails(self):
        for source in (
            "https://www.rustore.ru/catalog/app/com.other",
            "https://example.com/catalog/app/com.avito.android",
            "http://www.rustore.ru/catalog/app/com.avito.android",
        ):
            manifest = self.manifest()
            manifest["apps"][2]["source"] = source
            with self.assertRaises(ValueError):
                check(manifest, self.kotlin())

    def test_kotlin_drift_fails(self):
        with self.assertRaises(ValueError):
            check(self.manifest(), self.kotlin().replace("com.avito.android", "test.extra"))

    def test_schema_is_closed(self):
        manifest = self.manifest()
        manifest["apps"][0]["note"] = "unreviewed"
        with self.assertRaises(ValueError):
            check(manifest, self.kotlin())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest")
    parser.add_argument("--kotlin")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        result = unittest.TextTestRunner().run(
            unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
        return 0 if result.wasSuccessful() else 1
    if not args.manifest or not args.kotlin:
        parser.error("--manifest and --kotlin required")
    try:
        manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
        kotlin = Path(args.kotlin).read_text(encoding="utf-8")
        print(json.dumps(check(manifest, kotlin), sort_keys=True))
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
