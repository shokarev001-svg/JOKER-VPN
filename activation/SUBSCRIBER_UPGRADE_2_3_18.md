# Subscriber upgrade 2.3.18 — staged, not approved for distribution

The owner reported that the Shield test APK installed alongside the subscription app. This is expected for its separate package and test certificate; it is not an update.

Use only the existing permanent signing workflow on the reviewed feature/joker-activation branch, with its protected environment, explicit signing approval, pinned certificate and official package com.joker.vpn.app. Never sign a Shield test APK with the permanent key. Do not remove the test build's isolation or change the protected signing rules. The Gradle base version is 758; the permanent workflow sets the final versionCode using its run number.

Before distribution obtain the exact previous official APK and the new signed candidate, and use trusted Android SDK tools:
```
python3 .github/signing/subscriber_upgrade.py old.apk new.apk --tools /path/to/build-tools/37.0.0
```
Reject a different package, signer, or non-increasing versionCode. Do not assume the previous package/certificate based on a display name. Check all previously distributed variants separately.

On a dedicated physical Android device with an existing valid test subscription:
1. Record expiry, profile availability, routing choices and VPN status without logging credentials. Obtain a server backup before any authorized server work.
2. Install the candidate over the existing app without uninstall, clearing data, or forcing a downgrade. Confirm the installer offers Update.
3. Confirm the same subscription and expiry, no new voucher redemption, profile retained, successful status refresh, Wi-Fi/mobile connection, restart/reconnect and existing app exclusions. Check that the signed production build has the authorized activation endpoint.
4. Verify clean installation separately. No rollout if a gate fails. Do not modify the live server as part of this APK upgrade.

Existing subscribers should keep the original app and not enter a used voucher into the separate Shield test app. If access is lost, the documented administrator-only transfer candidate requires ownership verification, server compatibility and revocation tests; it is not deployed self-service recovery. Implement and verify a recovery credential/ownership flow before allowing reinstall or phone transfer; never make a spent voucher reusable as authentication.

This branch stages integration for review, not a released APK. Actual signing, real APK comparison, physical upgrade and recovery validation remain pending.
