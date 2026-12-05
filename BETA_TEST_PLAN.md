# JOKER VPN 1.0 — CLOSED BETA 05

Status: PREPARATION / NO DISTRIBUTION. Operator approved five participants on 6 December 2026. Proposed trial duration: seven days, no payment, one existing server. A passing build alone does not authorize distribution.

## Release gate

- [ ] Signed APK for the exact tested source revision, permanent certificate verified, APK SHA-256 recorded. No debug APK or signing material distributed.
- [ ] Install on operator's existing phone without uninstalling; import personal profile twice, ensure same GUID and no duplicate. HTTPS 5/5 on Wi-Fi and mobile; confirm actual traffic after handover and after full network loss. Test stopping VPN, user-initiated disconnect, and Android always-on/block-without-VPN option separately; don't claim kill switch unless verified.
- [ ] Verify raw credentials absent in Android diagnostic logs and any user-facing export; rotate both previously disclosed test UUIDs through a reviewed recovery procedure before inviting others.
- [ ] Verify subscription expiry, revocation of new connections, handling existing connections and API/DB failure; restore a protected backup. Do not treat this as commercial access control. If expiry cannot terminate existing connections, document limitation and establish safe manual closeout before invitations.
- [ ] Check current rules for intended location and distribution channel, privacy notice based on actual practices, contact/support path, GPLv3 license and complete corresponding source for distributed binary, third-party notices. Do not distribute prior to completion.

## Enrollment

Only after release gate is signed off, operator issues exactly five one-time keys on VPS (not Termux). Issue separately using the documented server.py command with --days 7 --valid-days 2; never paste keys into GitHub, chats or diagnostic reports. Issuing additional keys is not automatic. Track only aliases T01–T05 and activation status in an operator-private record. Each participant uses one device; no payments. Current scheme is installation-bound, not hardware-bound. Avoid clearing application data; account recovery is not implemented. Provide verified APK and corresponding source privately; explain how to remove application.

## Acceptance matrix

| Alias | Device/Android | Wi-Fi HTTPS 5/5 | Mobile HTTPS 5/5 | Network change/recovery | Repeat import | Reconnect | Issues |
| --- | --- | --- | --- | --- | --- | --- | --- |
| T01 | pending | pending | pending | pending | pending | pending | pending |
| T02 | pending | pending | pending | pending | pending | pending | pending |
| T03 | pending | pending | pending | pending | pending | pending | pending |
| T04 | pending | pending | pending | pending | pending | pending | pending |
| T05 | pending | pending | pending | pending | pending | pending | pending |

Operator monitors CPU, available memory, network throughput and service errors, aggregate active counts, disk free space, and subscription sync status. Avoid recording destination domains/IPs, UUIDs, tokens or user traffic. Validate retention policy and actual logging before making privacy promises. Stop enrollment if errors increase or the server becomes unstable. No automatic production configuration changes.

Success: all five participants complete acceptance tests, no unresolved severe crashes, authentication failures, credential exposure or unexpected direct traffic; record seven-day observations and closeout. No claim of availability or throughput guarantee. No sales or open public release until separate review.

## Feedback (private, redacted)

Participant alias; APK version; Android version; Wi-Fi/mobile; local timestamp; reproduction steps; expected and actual behavior; whether reconnect restored service. Do not send full raw logs, keys, UUIDs, device identifiers or screenshots containing credentials.

## Current known blockers

Prior Android manual fingerprint change restored connectivity. Source change and regression tests committed. Raw core JSON logging removed; complete leakage review still pending. Network handover fix and five unit tests committed. New CI results and physical-device verification pending. A previous debug job failed resolving the Kotlin plugin; same dependency version was used in a previously successful build, so do not blindly downgrade. Check fresh run results before changing dependencies.

## Evidence update — 6 December 2026 (operator screenshots)

- Signed APK build b27e2ef82a59c894472a7fb50966009baf904859: GitHub Actions run 47523861064 succeeded including tests and certificate verification. Operator installed the APK and demonstrated Wi-Fi and cellular connectivity, with reported delay 195–252 ms. Complete loss and duplicate import tests still outstanding.
- Both addresses are allocated to the same VPS. Reserve manually tested: app displayed successful connection, and VPS captured incoming TCP packets on reserve address. Netplan overlay generated successfully; persistence through reboot not tested. No automatic failover yet and no independent host redundancy.
- SHIELD deployed from afca6761707591733b030a0bf16cc5a17bbd4913. Five monitor unit tests passed on VPS, both timers active, initial protected backup created. Visible health checks passed, one active subscription, memory available 444 MiB, load 0.19, disk free 69.6%. Local TCP and API health are not external VPN end-to-end checks; notification delivery and backup restore remain unverified.
- No test participant keys issued yet. Keep release gate pending until missing checks are recorded, especially credential rotation, expiry/closeout, privacy/legal review and backup restoration.
- Official-only feature: JOKER BONUS referral program, see JOKER_BONUS.md. No bonus credits or payments in beta.
