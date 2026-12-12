# Shield native mutation evidence — 2026-12-12

- Source: `c2148564b3801212253eb96c8c5986e5f5c341c6` (development branch, PR 120 merge).
- Signed isolated ARM64 build: run 48970359040, artifact 16615545019. ZIP SHA-256: `efe63965acbbd6d35f19dfce0af40605e8117acf342ab245c5f0c838780f7b10`.
- Development push policy run 48970358997: success.
- PR 120 head `294ef770239b07e512aae7d7055c7329fcc7a8aa`, policy run 48969733745: success, including 40 concurrent admission rounds. Emulator run 48969729572: seven instrumentation cases passed, seven native stop confirmations across duplicate-start, native-cycle, invalid-profile and bound-service cases. Confirmed stop flag before subsequent start within those cases.
- This is not a physical-device test of the merged APK. No authenticated external tunnel, actual unexpected process destruction, real filtering resistance or automatic reserve switching is proven. All 34 physical acceptance cases remain NOT_RUN for this artifact.
- PR 121 candidate-only loopback experiment is pending and is not included in this artifact. No production release or server changes.
