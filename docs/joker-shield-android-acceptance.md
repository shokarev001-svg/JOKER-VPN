# Global Shield Android acceptance plan

Status: test plan, not completed tests. Use only a separately installed debug APK and authorized lab endpoints. Do not copy real subscriber profiles, credentials, or the production activation database into the test app.

## Build acceptance
- CI reports successful compilation and artifact creation.
- Verify APK digest, pinned dedicated test signing certificate, distinct package com.joker.vpn.shieldtest.stable, and arm64-v8a ABI. Match the exact CI source SHA and artifact ID; older debug packages are not interchangeable.
- Record exact source commit, core version and Android API level.
- A debug APK is not a production update.

## Device and network scenarios
| ID | Scenario | Expected evidence |
|---|---|---|
| A01 | Install alongside current app | Original package and stored profile unchanged |
| A02 | Fresh install without a profile | Clear disconnected state; no connection attempt |
| A03 | Authorized valid lab profile | VPN starts, authenticated test request succeeds |
| A04 | Missing credential | Clear error; no secret values in diagnostic logs |
| A05 | Invalid certificate or peer identity | No authenticated success; no insecure fallback |
| A06 | Disconnect Wi-Fi | State reflects network loss, no false verified claim |
| A07 | Restore Wi-Fi | Reconnection or clear failure, bounded retries |
| A08 | Wi-Fi to cellular and back | State changes correctly; no duplicate active tunnel |
| A09 | Authorized endpoint outage | Distinguish timeout from authentication failure |
| A10 | Android always-on VPN with lockdown | Check traffic during start, outage and stop |
| A11 | DNS, IPv4 and IPv6 | Check authorized lab capture for unintended traffic |
| A12 | Revoke VPN permission | Stop service and display disconnected |
| A13 | Stop and restart app | Correct state; no stale success indicator |
| A14 | Background and screen lock | Measure stability and battery cost |
| A15 | Redacted support report | No credentials, full configs, URLs with secrets or traffic content |
| A16 | Failed config update signature | Reject update; keep last valid config |
| A17 | Rollback attempt | Reject stale managed configuration |
| A18 | Remove debug app | Original app still installed with its data |

## Regression scenarios for recovery changes (PRs 52–57)

These are additional device/lab checks, not completed tests. Only execute on a test profile and authorized lab endpoints. Preserve the production app and all subscriber data.

| ID | Scenario | Expected evidence |
|---|---|---|
| R01 | Wi-Fi → cellular → original Wi-Fi in rapid succession | Older delayed handover discarded; no overlapping native reloads; latest connection test belongs to final network |
| R02 | Network loss during a connection test | Old probe cannot be published as a result for the new session |
| R03 | Change UI-selected profile during an active test connection | Network handover keeps the explicitly started profile; no silent substitution |
| R04 | User stops VPN during a pending or active reload | No unexpected restart; no stale success; verify actual native shutdown and OS routing |
| R05 | Revoke permission while reload is pending | No reconnect without authorization; service and UI reflect stopped state |
| R06 | Approved independent test endpoint unavailable, then restored | Record actual authenticated recovery or failure; no claims of reserve switching unless independently validated |

Record for each case: source SHA, CI run and artifact ID, Android API level, test network category, UTC time, PASS/FAIL/BLOCKED, redacted observations, recovery duration where measured, and leak-check evidence if applicable. Never record subscriber keys or traffic contents. All R01–R06 begin NOT RUN. R04/R05 require a build containing PR 57 or equivalent changes. R06 requires independent lab infrastructure; automatic node switching is not implemented by PRs 52–57.

Run A10 only with user consent and a known recovery method for Android lockdown. Only one VPN can own the Android VPN slot at a time: separate package installation does not mean simultaneous VPN tunnels.

## Lifecycle evidence distinctions

For A13 and R04, keep normal app stop/restart, direct Android service stop while a client remains bound, actual service destruction, and process termination as distinct observations. A stop request or UI status alone does not establish that the native controller has stopped or the OS VPN route is gone. Record the observed service/process transition, native completion if observable, and OS VPN state; after an explicit restart, check that evidence belongs to the new session.

Do not infer actual service destruction from `stopService` returning successfully. A bound service may remain alive; use an authorized test build and record that case separately. Process termination may not invoke `onDestroy`; test recovery independently, including whether the app incorrectly reports an old connection as verified. If native or OS state cannot be observed, mark that portion BLOCKED rather than PASS. Do not force-stop the production app or alter its stored profile.

A loopback-only native routing test is not evidence of an authenticated external VPN tunnel or an operational reserve switch. For A03/R06, retain separate authorized lab observations of actual tunnel traffic and endpoint identity. These clarifications do not add case IDs or change the 34-case evidence completeness schema.

## Release gate
Each case is NOT RUN until evidence is recorded. Record PASS/FAIL/BLOCKED, redacted observations and build SHA. Unit policy tests do not establish device leak prevention, operational failover or resistance to network filtering. No subscriber rollout without verified A01–A18, R01–R06 and T01–T10 (34 cases total), authorized infrastructure, backup recovery and a reviewed release build. Transport cases T01–T10 are defined in [transport resilience acceptance](joker-shield-filtering-resilience-lab.md). The offline `tools/shield/device_evidence_gate.py` checks record completeness only: missing, FAIL, BLOCKED or NOT_RUN cases prevent completeness. Even a complete PASS record is not authenticated evidence or release approval. Independent review of the redacted observations and owner approval remain mandatory. A successful policy-only CI run cannot substitute for a successful Android APK build.
