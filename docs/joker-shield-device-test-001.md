# Shield test build 001: initial device observations

Build: GitHub Actions run 48395955723, source 7dda669cc4ac17da2b920a1bfdb12ae6467b8397, artifact 16332950192 (arm64).
Evidence: tester reports installation and supplied screenshots of main screen and settings. No subscriber data, screenshots or device identifiers retained here.

| Acceptance case | Status | Evidence / limitation |
|---|---|---|
| A01 | PARTIAL | Test UI launched; independent package verified by CI. Original app data preservation not independently confirmed on device. |
| A02 | PASS (UI only) | Empty profile displayed; connect and connection check controls disabled. No packet capture performed. |
| Settings navigation | PASS (UI only) | Settings opened; VPN, core, DNS, connection control and advanced sections rendered. |
| A03–A18 | NOT RUN | No test VPN connection, traffic capture, server or signed configuration experiment performed. |

The Android status bar displayed a VPN indicator; it is not evidence that the Shield test app owns the active VPN. Keep current VPN and its settings untouched during UI-only testing.

## Upgrade safety
Debug builds on fresh CI runners may have different signing certificates even when package IDs match. Never uninstall the production app to resolve a debug signature conflict. If an update is rejected, verify package identity and signing certificate first. Only the test package com.joker.vpn.shieldtest may be replaced after explicit confirmation that no important data is stored in it. A stable test signing key must be separate from production and protected before enabling repeatable signed updates.

## Next gate
Build 004 introduces a read-only Shield settings panel. Confirm labels, localization and navigation; check that it reports unverified tunnel and reserve status honestly and that no settings are silently modified. Live tunnel and network resilience tests remain blocked pending an authorized test endpoint.
