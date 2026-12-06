# JOKER VPN Preview 32 — acceptance and release gates

Build source: 702d1f22ad4ae026a69e1a65f9e8740de2d8d54b.
Build run: https://github.com/shokarev001-svg/JOKER-VPN/actions/runs/47620563839
Security regression: https://github.com/shokarev001-svg/JOKER-VPN/actions/runs/47605629518

## Artifact acceptance (not yet confirmed)
- Run 32 must finish successfully; fetch its nonexpired artifact from that run, not another branch.
- Match SOURCE_COMMIT to the build source above; verify APK.sha256 against the APK bytes. A checksum bundled with the APK detects corruption but is not independent proof of authenticity.
- Verify Android package com.joker.vpn.preview and debug signature using aapt2/apksigner. Never distribute as the permanent release.
- Keep the installed working VPN and its profiles untouched. Stop the old tunnel before starting the preview; Android normally permits one VPN tunnel per user.
- Test only with an authorized disposable test profile, never an exported administrative profile.

## Phone checks (all PENDING)
- Install side by side; launch in Russian; open support and local diagnostics; inspect only sanitized information.
- Wi-Fi: 5 successful HTTPS checks; disconnect and reconnect.
- Mobile data: 5 successful HTTPS checks; switch networks and verify recovery.
- Close/reopen app and verify settings persistence. If any failure, stop preview and return to existing VPN without deleting data.
- Record only test ID, Android major version, build SHA and PASS/FAIL. No UUIDs, addresses, tokens, full logs or profiles.

## Separate staging integration required
The current debug workflow does not set JOKER_ACTIVATION_URL or JOKER_SUPPORT_ENABLED. Gradle defaults are empty and false respectively. Therefore a successful run 32 cannot establish real activation, remote support delivery, or reply retrieval. Do not mark these checks passed because the local UI opens.
- Prepare an authorized isolated HTTPS staging endpoint and disposable database/profile pool. Verify TLS and restricted access before enabling remote support.
- Build a separate staging preview with explicitly reviewed endpoint and support flag; never enable these on the existing working service simply to pass tests.
- Test activation, repeated import, ticket submission/status/reply, cross-account isolation, revocation, expired keys, backup restoration and failure handling.
- Production signing requires explicit approval and the separately protected signing workflow. Review privacy, retention, license and applicable distribution requirements.
- Only after all mandatory gates: up to five individual free beta invitations, no payments.

No staging endpoint, APK installation, server deployment or invitations are created by this document. Do not claim beta readiness until independent evidence is available.
