# GLOBAL SHIELD — Kill Switch device acceptance gate

Status: implementation preview; physical device evidence pending.

Android Always-on VPN with Block connections without VPN is the enforcement mechanism. Ordinary app startup, a VPN icon, a successful latency probe, or the observer's ENABLED diagnostic do not prove absence of leaks. The user must explicitly enable these Android settings. No root privileges or silent policy changes.

## Preconditions
- Separate test device or test profile, no production subscribers.
- Record Android version, build identity and whether VPN and lockdown are enabled.
- Use only controlled test destinations and synthetic data; do not capture subscriber traffic.
- Do not use the already exposed test credential.
- Check per-app exclusions, LAN sharing, and direct routing independently; OS lockdown alone does not establish that the VPN process forwards all traffic privately.

## Required device checks
With a controlled network observer and controlled IPv4, IPv6 and DNS test destinations, confirm no unprotected application traffic for each transition:
1. Before authenticated tunnel establishment.
2. Gateway unavailable while VPN is active.
3. Wi-Fi to cellular and cellular to Wi-Fi.
4. App process terminated or core crashes.
5. VPN reload and restart.
6. Device reboot before tunnel is ready.
7. VPN permission revoked or a different VPN selected: record OS behavior separately; do not claim protection when policy is no longer active.
8. Lockdown explicitly disabled: status must no longer indicate lockdown confirmation.

Record PASS, FAIL or UNKNOWN for each family and DNS separately. UNKNOWN is not a pass. Confirm recovery after restoring a working connection, with a new session/network epoch. If traffic escapes, or observations are missing, withhold release and protected-status claims. System behavior can differ across devices and OS versions.

References:
- https://developer.android.com/develop/connectivity/vpn
- https://developer.android.com/reference/android/net/VpnService

This gate does not change routing, enable lockdown, install an APK, or prove runtime protection.
