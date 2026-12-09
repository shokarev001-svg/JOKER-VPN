# Global Shield Android acceptance plan

Status: test plan, not completed tests. Use only a separately installed debug APK and authorized lab endpoints. Do not copy real subscriber profiles, credentials, or the production activation database into the test app.

## Build acceptance
- CI reports successful compilation and artifact creation.
- Verify APK digest, debug signature, distinct package com.joker.vpn.shieldtest, and expected ABI.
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

Run A10 only with user consent and a known recovery method for Android lockdown. Only one VPN can own the Android VPN slot at a time: separate package installation does not mean simultaneous VPN tunnels.

## Release gate
Each case is NOT RUN until evidence is recorded. Record PASS/FAIL/BLOCKED, redacted observations and build SHA. Unit policy tests do not establish device leak prevention, operational failover or resistance to network filtering. No subscriber rollout without verified device tests, authorized infrastructure, backup recovery and a reviewed release build.
