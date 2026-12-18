# JOKER SHIELD V1 — beta acceptance specification

Status: proposed, not implemented. Target: signed Android closed beta (five participants).

## Reliability and protection
- Determine connected state from authenticated tunnel health, not merely a running service or open TCP port.
- Use only pre-authorized service endpoints and provider-compliant configuration. On a confirmed transport outage, attempt bounded recovery with backoff; validate the recovered tunnel before marking it connected. Stop retries on explicit user disconnect or invalid/expired subscription.
- Preserve subscription identity, expiration and revocation semantics; never silently reactivate expired credentials.
- Fail closed when leak protection is enabled; verify Android VPN lockdown compatibility and DNS/IPv4/IPv6 behavior during network changes and failures.
- Authenticate configuration updates; reject invalid signatures, malformed configuration and unauthorized version rollback. Retain the last known good authorized configuration and define a safe local recovery procedure.
- Keep diagnostics minimal; never log tokens, private keys or browsing destinations.

## Acceptance checks
1. Simulated primary transport outage, healthy authorized standby, both endpoints unavailable, intermittent failure and repeated network transitions.
2. No false connected indication before tunnel verification; bounded retries and cancellation.
3. Subscription and profile survive same-signature APK update; expired or revoked subscriptions remain invalid.
4. DNS and IPv4/IPv6 leak checks during disconnect/reconnect, Wi-Fi/mobile transition and Android process restart; clearly report limitations.
5. Reject tampered configuration and verify recovery from a failed update.
6. Verify signed build in CI, then separately test Android installation and actual tunnel connectivity on Wi-Fi and mobile data.

## Release safeguards
No live server changes or replacement of addresses as part of this draft. No endpoint secrets or subscriber identifiers in this public repository. Existing working beta remains intact. No distribution until tests and authorized deployment gates pass. Network filtering cannot be guaranteed to be overcome.
