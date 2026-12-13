# Session protection and application exceptions

Owner-approved use case (2026-12-13): direct access to selected installed apps, e.g. Gosuslugi, SberBank and Avito, without repeatedly stopping the VPN. No package is automatically exempted by name. Reuse existing per-app routing and explicit bypass mode; preserve user selection. Excluded apps expose the normal IP, and OS lockdown may block their traffic. Do not silently disable Android always-on or lockdown. No claim that any specific third-party app accepts a connection.

## Acceptance (not run)
- Start with no new exclusions; user explicitly selects installed apps in bypass mode.
- Stop VPN before editing, reconnect to apply; validate persistence and removal of selections.
- Verify on an authorized device that selected app traffic is direct while a nonexcluded app uses the authenticated tunnel, including DNS, IPv4 and IPv6.
- Verify behavior under Android lockdown, network handover, deliberate stop, and unexpected service/process death; distinguish OS block from application failure.
- Keep existing profiles, credentials and membership unchanged. No production rollout until reviewed and device-tested.

The home shortcut and disclosure reuse the existing settings screen. This is not a new routing engine or evidence of session-only leak prevention.

## Owner's example selection for device testing
Gosuslugi, SberBank Online, Avito, T-Bank and VTB. Examples only; do not identify packages by display name or auto-enable exclusions. Verify installed app identity and obtain explicit selection in the device UI. Check that removing an exclusion returns that app to default routing after reconnect. The selection in the chat preview is not a device configuration or a passed test.

## In-place update acceptance (2.3.14 to 2.3.15; not run)
- Candidate source branch: shield/session-update-2.3.15; expected signed build run 49051603775. Do not equate compile success with a signed, published or compatible APK.
- Before installation, verify the existing device package is com.joker.vpn.shieldtest.stable, its signing identity matches the verified candidate, and the candidate version code is higher than the installed version. Never replace the production package with a test package or request uninstall/data clearing on mismatch.
- Verify the signed candidate identity and digest from CI. Record only non-sensitive build metadata. Check that the installer presents Update, not a new installation. User approval is required.
- Before and after updating, compare whether a test profile is present, selected profile remains selected, app-routing mode and selected exceptions persist, and connection can be established. Use synthetic profiles for automated tests; never collect keys, tokens, credentials or banking data. Production activation and subscription preservation require separate tests on the production package.
- Exercise manual disconnect with Android lockdown disabled only after explicit user consent, then test direct app access and nonexcluded traffic separately. Restore the user's preferred Android settings afterwards. An unexpected process death with lockdown disabled may expose traffic; do not mark session-only protection verified from a normal disconnect test.
- Do not require downgrade/uninstall to recover. Stop rollout on incompatibility or failed retention; prepare a forward fix. Keep current production release untouched.

## Retained-interface recovery acceptance (not run)
This change is newer than the signed candidate from run 49051603775; that APK must not be used to claim this recovery behavior.

| ID | Action / fault | Required observation |
| --- | --- | --- |
| SR01 | Manually disconnect while VPN works | Session ends, no late recovery; direct access returns only when OS lockdown and always-on permit it. |
| SR02 | Lose upstream during active VPN, restore same network | Existing tunnel interface remains; no unexpected direct packets from nonexcluded test apps; connection recovers or visibly reports failure. |
| SR03 | Induce core reload failure on isolated test profile, then change upstream | Retry may use only the same valid retained interface and current profile. No replacement interface or unrelated session. |
| SR04 | Explicit stop during failed-core recovery | Stop reservation takes priority; no late success or automatic reconnect from the obsolete session. |
| SR05 | Revoke permission or destroy service | No recovery from obsolete interface. Record OS lockdown state; without lockdown direct access may occur. |
| SR06 | Wi-Fi to cellular and back with user-selected exclusions | Check IPv4, IPv6 and DNS independently for included and excluded test apps; no automatic change to selection. |

Use controlled test apps and synthetic profiles; UI status is not packet-level proof. Record each result as NOT_RUN until measured on an authorized device. If a failure needs another software change, issue a new higher-version signed candidate instead of publishing different APK contents under the same update identity.
