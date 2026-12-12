# Android emulator evidence — 2026-12-12

These are separate, completed x86_64 API 35 emulator CI runs with synthetic inputs and disposable matching APK signing. They are not the physical ARM64 acceptance record.

| Test | Source SHA | CI run | Result |
|---|---|---|---|
| Fresh install, disabled connect/check controls, no daemon on initial launch | `70f29627ff8f99676de03d2714824748d875c46e` | [48952908273](https://github.com/shokarev001-svg/JOKER-VPN/actions/runs/48952908273) | PASS |
| Android Keystore AES-GCM storage, signature rejection, expiry, tamper, older ciphertext rejection against supplied version floor | `5950a7cdc9751d331c86b02edc05c72e1d7b08a2` | [48953275920](https://github.com/shokarev001-svg/JOKER-VPN/actions/runs/48953275920) | PASS |

Each instrumented run reported OK (1 test) and explicit PASS scope. Neither tested a VPN tunnel or physical device. Keystore test used an externally supplied synthetic version floor; durable independent authority is not established.

ARM64 artifact 16608936007 is from source `312281d24753dff5b6cdafe26034f7bb7b774bf4`, successful build 48954784061. Its 34 physical acceptance cases remain NOT_RUN. Do not transfer emulator evidence or older device evidence to those cases. Combined run 48954824292 and service test run 48955033293 were in progress when this note was created. No production rollout or real subscriber data is involved.
