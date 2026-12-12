# Recovery evidence — 2026-12-12

- PR 113 emulator run https://github.com/shokarev001-svg/JOKER-VPN/actions/runs/48963390247: five instrumented cases PASS.
- PR 114 head `39b1d7f25e4cfb8c0b95d625803324d481aedeea`, emulator run https://github.com/shokarev001-svg/JOKER-VPN/actions/runs/48964109109: six instrumented cases PASS; invalid synthetic profile rejected, service destroyed before explicit corrected start, subsequent normal stop. Offline API 35 x86_64 only.
- PR 115 source policy run https://github.com/shokarev001-svg/JOKER-VPN/actions/runs/48964512011: PASS; direct onDestroy runtime test pending in PRs 116/117.
- Merged development SHA: `3e54db46035a72aa4bc8c3989dcb8890a7c7f21f`; signed ARM64 build https://github.com/shokarev001-svg/JOKER-VPN/actions/runs/48965069513/artifacts/16612279958 succeeded, ZIP SHA256 `87b6effa9f901b68229791d594dc35aee7d0f33223106e1e78a5ebcaaafc882b`.
- All 34 physical acceptance cases NOT_RUN on this exact artifact. No authenticated tunnel, leak prevention, automatic server switching, process death recovery or filtering resistance established by these emulator cases. No rollout to production.
