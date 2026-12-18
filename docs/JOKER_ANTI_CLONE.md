# JOKER ANTI-CLONE — staging only

## Scope and limitations
The repository is public and the Android client is based on GPLv3-licensed software. Recipients retain the rights granted by applicable licenses. Do not prohibit lawful copying, modification or redistribution of covered software; provide corresponding source and required notices for distributed builds. R8 is an optimization/obfuscation measure, not DRM or proof of authenticity. A copied APK or independently implemented client cannot be categorically prevented. Protect the service, subscriber accounts, signing keys and separately developed server-side assets instead. Do not publish production credentials or proprietary independent server components in this repository. Check license obligations for each dependency and any proposed separate service before release.

## Staging change
The normal build remains unchanged. From the V2rayNG directory, enable the optional release R8 experiment with:
```sh
./gradlew :app:assemblePlaystoreRelease -PjokerStagingMinify=true
```
This command is a proposed staging invocation, not a confirmed successful build. Use existing authorized CI signing procedures; never commit signing keys or their passwords. Keep mapping artifacts access-controlled and associated with the exact build. Review Gson/reflection, JNI bindings and serialization for shrinker compatibility before rollout; add narrow keep rules only as justified by tests.

## Service security design (not implemented by this PR)
- Authenticate individual accounts and enforce authorization, expiry, quotas and revocation on the server. Never trust a client-side Boolean or embedded shared secret.
- Use an Android Keystore-generated per-install key for optional proof of possession during activation and renewal; bind challenges to account, audience, session and expiry, consume once, and support legitimate device replacement. Attestation, where available, is a risk signal rather than the sole authorization condition. Do not collect IMEI or other persistent hardware identifiers.
- Use TLS, rate limits and bounded token lifetimes. Avoid logging tokens, traffic contents or device identifiers. A copied credential must be revocable. Plan safe recovery and rollback, including false positives and temporary network loss.
- Verify official APK signatures for update authenticity with the existing release key; preserve the current signing identity and update compatibility. Do not rely on a local signature check as server-side proof.
- Keep server credentials and independent service algorithms outside the client. Audit Git history and build artifacts for accidentally published secrets; rotate any verified exposed secrets via a separate authorized operation.
- Protect JOKER branding separately without restricting rights granted under GPLv3.

## Gates for expanded free beta
- [ ] Build and test both baseline and opt-in release variants; verify exact artifact signature, installation and in-place update on authorized devices.
- [ ] Verify activation, renewal, Wi-Fi/mobile switching, manual disconnect and recovery, existing VPN privacy controls and authorized network tests.
- [ ] Verify R8 compatibility with JNI, JSON/serialization, settings persistence, crash diagnostics and update flow.
- [ ] Implement and test server-side authorization with copied/expired/revoked credentials, replayed challenges and legitimate device replacement.
- [ ] Confirm no embedded production secrets and verify corresponding source, notices and third-party license compliance.
- [ ] Confirm the current 24-hour test and small beta are stable before any expanded distribution.

No subscriber APK, signing configuration, production server or live account is changed by this PR. No claim of complete clone protection or completed security testing.
