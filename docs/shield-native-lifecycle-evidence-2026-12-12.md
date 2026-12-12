# Android laboratory evidence — 2026-12-12

- PR 112 head: `cc398fc9df5a4b1798feaaa5d4290f840c8a5342`.
- Emulator CI: https://github.com/shokarev001-svg/JOKER-VPN/actions/runs/48962495209 — PASS, four instrumentation cases, API 35 x86_64. One core startup, one retained active core marker, one service destruction; no explicit startup or shutdown error. Synthetic unreachable loopback endpoint only.
- Merged development SHA: `e03fad2ea7dd3436054cafbd97549946dc543b30`.
- ARM64 test artifact: https://github.com/shokarev001-svg/JOKER-VPN/actions/runs/48963120559/artifacts/16611819118 — build succeeded; ZIP SHA256 `194c6c79327e8902c97aba5f238c78d79c104c2955bf12fa3d145af5de0ae1be`.
- Physical-device acceptance: all 34 cases NOT_RUN for this exact build. Emulator results do not establish tunnel forwarding, authenticated reachability, leak prevention, reserve switching or filtering resistance. PR 110 and combined PR 113 remain pending.
