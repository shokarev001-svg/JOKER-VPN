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
