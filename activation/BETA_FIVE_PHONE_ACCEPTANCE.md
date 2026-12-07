# Closed beta: five-device acceptance

Baseline: Android API 34, versionCode 4100026. Owner reported working Internet and YouTube on Wi-Fi and mobile data on 2026-12-07. One device only; not a five-device pass.

Keep the known-working installation and server unchanged until the next APK passes CI and signing identity checks. Do not distribute administrator credentials or shared VPN keys. Provision five separate revocable member profiles using the existing invitation workflow.

| Check | Acceptance |
|---|---|
| Install and activation | Signed APK, correct package/version, individual invitation, no unexpected permissions |
| Wi-Fi and mobile data | Connect, run core test, open a site and play video on each network |
| Network switching | Wi-Fi to mobile and back; connection recovers or clearly reports failure |
| Background | Screen locked for 15 minutes; verify connectivity after unlock |
| Disconnect/reconnect | Repeat three times; verify actual connectivity and no stale test evidence |
| Support | Share report v2; no raw IP, token, server URL or logs; direct ticket schema unchanged |
| Negative control | No network or deliberate disconnect: never report success from a stale test |
| Revocation | On a dedicated test profile, revoke access; confirm other members unaffected |

Record tester alias, APK version, Android version, network type, pass/fail and report without credentials. A core test success and an external IP lookup are not proof of protocol handshake, all-app routing, or leak protection.

Release gate: all acceptance rows per tester recorded, blockers resolved, signing and rollback verified; no billing, localization expansion, referrals or FREE limits in this diagnostic change.
