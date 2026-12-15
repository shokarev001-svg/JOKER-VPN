# Stable Shield test: 2026-12-10
CI source d790e0876211a14e561c38e1d1a39911682f5da6; run 48399575820; artifact 16381870579. CI build, dedicated test signing, package/label checks and artifact upload succeeded. Expected separate package com.joker.vpn.shieldtest.stable. Device screenshots supplied by owner show main screen without a selected profile and Russian GLOBAL SHIELD settings. Exact installed package, signer and source are not independently confirmed on device; no credentials or screenshots retained.
- Main screen launch and disabled connect/check actions: PASS (UI only).
- Settings navigation and Russian Shield labels: PASS (UI only).
- Diagnostics accurately report unverified tunnel/leak protection, automatic switching disabled, and no confirmed reserve servers: PASS (UI only).
- Original app and subscriber data preservation: not independently verified.
- A03–A18 network/lifecycle scenarios: NOT RUN. No evidence of actual authenticated tunnel, leak protection, or filtering resilience.
Next gate: authorized separate test endpoint and test account, verify exact installed package and signing certificate, then run the Android acceptance plan. Android VPN slot is shared; do not interrupt the owner's current tunnel or enable lockdown without informed consent and a recovery path. No production changes, paid resources or subscriber credential reuse.
