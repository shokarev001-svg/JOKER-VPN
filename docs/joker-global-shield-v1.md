# JOKER GLOBAL SHIELD — V1
Status: design and diagnostic prototype; not deployed. Base: feature/joker-activation.
## Incident 2026-12-09
Two addresses on one VPS unreachable on TCP 22/443 from a mobile test network. Xray process running in Docker, both source addresses returned HTTP 200 on outbound HTTPS. During one inbound capture no TCP/443 packets arrived. Cloud firewall groups absent. Exact cause unconfirmed; host network, routing, provider controls and client network require independent checks.
## Goals
* Independent fault domains: separate VPS, providers and regions, no shared single control-plane dependency. Start with two independently validated nodes; third after budget approval.
* Preserve subscriber entitlements; per-node credentials issued through authenticated control plane, no shared admin secrets on clients.
* External health measurements from at least two authorized networks, distinguishing TCP reachability from authenticated tunnel verification. Never equate TCP success with service health or a timeout with censorship.
* Client state machine: offline, connecting, verified, degraded. Bounded retries with jitter, cooldown and user-visible status. No direct traffic leak when VPN is required; respect Android always-on VPN and lockdown settings.
* Signed configuration envelope, version and expiration validation, replay prevention, public verification keys embedded in app, private signing keys offline. Staged rotation with rollback to a still-valid known-good configuration. Never fetch unsigned replacement profiles.
* Protect operator credentials with MFA, least privilege and restricted SSH; keep existing rules until reviewed. Backups encrypted, restoration tested separately. DDoS mitigation through provider support, rate limiting for control plane, resource budgets.
* Privacy: collect coarse success/failure and node ID only; no traffic content, subscriber IPs, UUIDs or keys in monitoring output. Retention bounded.
## Rollout
1. Establish baseline on current VPS and independent external monitoring; resolve incident with host support. The accompanying Python prototype tests TCP only and never modifies a server.
2. Build control plane and signature verification, isolated from production credentials. Review API and Android integration.
3. Provision independent node after user approves cost. Validate authenticated tunnel and network transitions.
4. Beta cohort of five; exercise failed node, control plane unreachable, signature invalid, stale config, Wi-Fi/mobile switch, IPv4/IPv6, DNS leaks, kill switch, restart, recovery and battery impact.
5. Roll back on any leak, invalid signature acceptance, subscriber entitlement loss or regression. No live deployment without passing checks.
## Acceptance
No profile deletion or key reset for existing subscribers. No unsigned update. TCP success alone never counts as tunnel verified. A node failure must not imply all nodes are down; distinguish unknown measurement from failed measurement. Target recovery under 30 seconds in controlled tests, not a guarantee. Independent servers and monitoring require actual provisioning.
