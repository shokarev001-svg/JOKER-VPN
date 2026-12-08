# JOKER SHIELD — approved roadmap

Approved by project owner on 2026-12-08. Integrated into JOKER VPN, not a separate app. Requirements, not an implementation or deployment claim.

1. Connection self-diagnostics: distinguish network, API, tunnel, service and subscription failures.
2. Automatic authenticated profile refresh and safe reconnection, with bounded retries, explicit stop respected and last-known-good profile retained.
3. Validated redundant endpoint selection and health checks.
4. Independent servers/providers for infrastructure fault tolerance; procure only with owner approval.
5. Support multiple tested VPN protocols, preserving client and server security.
6. Secure, authenticated and signed configuration and redundant activation API; preserve membership identity and expiry.
7. Adaptive connection selection based on availability and error telemetry; minimize collection and avoid secret logging.

## Acceptance criteria
- Target recovery 5–30 seconds when a healthy reserve and network path exist; measure, not guarantee.
- No new vouchers, reinstall or manual profile editing for ordinary endpoint recovery.
- Preserve UUID, membership token and expiry; prevent traffic leakage during recovery, respect Android VPN permissions and deliberate disconnect.
- Test Wi-Fi and mobile networks, offline and failed API cases, invalid configuration, independent server outage, and application upgrade preserving data.
- Maintain working beta service; stage/test changes separately before deployment; no new costs without approval.
- P0: automatic profile refresh and reconnect as described in BETA_ENDPOINT_RECOVERY_TODO.md. Complete before wider rollout.
