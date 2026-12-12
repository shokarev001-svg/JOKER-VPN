# Owner-reported Android smoke observations — 2026-12-12

Candidate CI build: 48909091769, artifact 16588686205, source 25e91796c61eb2d4a82719dabba19ff0f2c6df9a. Installed version displayed as 2.3.14-shield-test; exact source, package and signing certificate not independently verified on the device. Do not mark the formal 34-case acceptance record complete based on these observations.

| Related case | Observation | Scope / remaining evidence |
|---|---|---|
| A01/A02 | Test UI launched without profile; connect/check disabled; Shield settings and system VPN settings opened | Original app data and package identity not independently checked |
| A03 | Owner imported test profile; app reported successful connection; browser/video worked | Credential authorization and independent authenticated lab evidence not established |
| A06/A07/A08 | Wi-Fi and 4G worked, same VPN exit observed; after airplane mode owner reported recovery without manual reconnect | Reverse transition, time-to-recovery, stale probe and duplicate tunnel checks pending |
| A14 | Connection check succeeded after reported five minutes with screen locked | No continuous capture or controlled battery measurement |
| A11 | Browser DNS tests showed Cloudflare; WebRTC showed VPN exit plus RFC1918 address; IPv6 test unavailable | No apparent public IPv4/DNS leak in browser steady state; IPv6, non-browser traffic and transition captures pending |
| A10 | Android always-on/lockdown controls available; owner enabled them and reported browser internet unavailable after manual VPN disconnect, and working upon connection | Preliminary OS lockdown observation; both final flags, crash/outage/startup and controlled IPv4/IPv6/DNS captures pending |

No screenshots, IP addresses, credentials or subscriber data retained here. Results are user-reported smoke observations, not authenticated acceptance evidence.

## Next gate: server outage and recovery
Current RecoveryPolicy, NodeSelectionPolicy and ShieldCoordinator are pure decision functions; their tests do not establish active runtime failover. Existing UI says automatic switching is disabled. Use independent authorized lab infrastructure and fresh dedicated test credentials, with no production service interruption. First establish authenticated test connectivity, verify actual outage/recovery of the same test endpoint, then evaluate reserve-node behavior separately. Do not assume a reserve is configured or a TCP-only check proves a protected tunnel. Keep manual recovery available and avoid testing lockdown on an essential connection without a recovery plan.
