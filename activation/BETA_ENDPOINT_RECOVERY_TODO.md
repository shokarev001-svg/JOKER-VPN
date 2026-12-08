# P0: automatic endpoint recovery before wider beta rollout

Status: requirements only; not implemented or deployed. Incident 2026-12-08: activation endpoint changed, owner device recovered, existing subscribers retained a cached profile. Membership status refresh currently does not fetch a profile; manual Add VPN profile is needed.

## Implementation checklist
- [ ] Fetch authenticated current profile on connection request and controlled recovery after connectivity failure; preserve membership token, UUID and expiry.
- [ ] Atomically replace only managed profile, avoiding duplicates and preserving last known good data on invalid/unavailable API response.
- [ ] Safely reconnect on endpoint change; respect explicit disconnect and Android VPN permission; bounded retries/backoff and clear status.
- [ ] Support validated reserve endpoints and availability checks, with authenticated configuration, no secret logging and no traffic leakage during recovery.
- [ ] Add external availability diagnostics; distinguish API failure, tunnel failure and expired membership.
- [ ] Unit/integration tests: stale cached endpoint, active membership refresh, invalid/unavailable API, offline recovery, duplicate prevention, retry limits, explicit stop, expiry, unchanged credentials.
- [ ] Test upgrade preserving application data and end-to-end recovery over Wi-Fi and mobile networks; verify with beta subscribers before wider rollout.

Acceptance: after an authorized endpoint change, an existing active subscriber recovers without reinstalling APK, redeeming another voucher, manually editing IP or manually adding a profile. No production rollout or claim of completion until verified.
