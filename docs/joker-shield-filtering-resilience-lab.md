# GLOBAL SHIELD — transport resilience acceptance

Status: required test plan, not completed tests. No production changes. Do not equate transport compatibility, successful compilation, or TCP reachability with verified resilience.

## Evidence and scope

Censored Planet (IMC 2022): https://censoredplanet.org/papers/tspu-imc22.pdf
OONI (2024): https://ooni.org/post/2024-russia-report/
Project X transport documentation: https://xtls.github.io/en/config/transport.html

Independent studies report IP, TLS/SNI and QUIC filtering and differences between networks. These historical measurements do not identify the cause of the JOKER incident or establish current availability. The upstream transport documentation is not proof of the exact bundled native engine's behavior.

## Before testing

- Record exact source SHA, CI artifact, Android API level, and shipped native core version.
- Use only authorized test endpoints and test credentials, independent provider fault domains, and approved costs. Preserve existing subscriber keys and data.
- Validate supported VLESS/TLS, VLESS/REALITY, and Hysteria2 profiles using existing native capabilities; record WireGuard as a compatibility baseline where supported. Do not accept insecure certificate settings or unverified peer identities.
- Compare tests on Wi-Fi, mobile data, and an independent authorized reference network. Do not collect subscribers' browsing history, IPs, credentials or packet contents. Use synthetic traffic.
- Establish an explicit baseline with no impaired link. Test only infrastructure and networks where measurements are authorized.

## Controlled lab scenarios

| ID | Impairment or condition | Acceptance evidence |
|---|---|---|
| T01 | Unimpaired baseline | Authenticated tunnel; DNS, IPv4 and IPv6 privacy checks; throughput and latency recorded |
| T02 | Endpoint temporarily unavailable | No false protected state; bounded recovery; verify native state and timing |
| T03 | TCP path failure | Distinguish connection failure from identity failure; no insecure fallback |
| T04 | UDP path failure | Correct status, bounded retry, no false verified claim |
| T05 | Latency, loss and throughput degradation | No reconnect storm; record completion and resource use |
| T06 | Invalid peer identity or certificate | Reject connection; no bypass of authentication |
| T07 | Wi-Fi/mobile transitions and explicit stop | No stale results or unexpected restart |
| T08 | Independent test node failure | Measure actual recovery on approved infrastructure only after switching is implemented |
| T09 | Management service unavailable | Verify only valid, previously authenticated configuration can be used; no unsigned update |
| T10 | Long-run device test | 24-hour stability, memory, CPU and battery observations; no traffic leaks |

Compare each profile with its own unimpaired baseline. Record failed trials as well as successes, repeat on independent networks, and keep source, build and test identity separate. A single failure is not proof of deliberate filtering. Do not test by disrupting public networks or existing subscribers.

## Release gate

All cases are NOT RUN. The release-record completeness check requires all 34 A01–A18, R01–R06 and T01–T10 case IDs to be PASS. An unsupported or untested case remains BLOCKED or NOT_RUN; do not silently omit it or fabricate a PASS. A complete record is not authenticated evidence or release approval. Target controlled recovery under 30 seconds; measure, do not guarantee. Never claim resistance to a particular filtering system without reproducible authorized network measurements. No deployment until provider rules and applicable obligations are reviewed and the owner approves rollout. No server provisioned by this change.
