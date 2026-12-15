# Transport compatibility assessment
Reviewed official sources:
- https://xtls.github.io/en/config/transports/index.html
- https://xtls.github.io/en/config/transports/reality.html
- https://v2.hysteria.network/docs/developers/Protocol/
- https://support.torproject.org/tor-vpn/circumvention/using-bridges/
- https://ooni.org/support/interpreting-ooni-data/

Repository inspection: EConfigType and ProfileItem expose VLESS, Hysteria2, WireGuard and REALITY/XHTTP fields. ServerHysteria2Activity provides a profile editor. These observations are not proof that the shipped native core supports every combination. Tor pluggable transports are separate dependencies and require a separate security, licensing, Android lifecycle, resource and privacy assessment. Do not silently route subscribers through third-party networks.

TransportReadiness is observe-only. It checks selected profile metadata without logging credential values, does not claim connectivity or modify configuration. It intentionally does not certify key format, engine capability, certificate validation or server-side readiness.

Acceptance gates: validate exact shipped engine and version, use authorized test endpoints and test accounts, verify authenticated connections and DNS/IPv4/IPv6 behavior, test network transitions, packet loss and endpoint outage, reject invalid signatures and unsafe certificate settings in managed profiles. Distinguish timeout, DNS error and TLS errors from confirmed network interference. Require user consent for material routing or privacy changes. No production deployment until provider permission, applicable obligations, cost approval, and device tests are complete.
