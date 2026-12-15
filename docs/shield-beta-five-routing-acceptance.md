# JOKER VPN — five-user closed beta routing acceptance

Baseline: 2.3.16-shield-test, source commit `9423cce8031456978518c0ec376695ab44611dd6`. The owner's 24-hour observation was successful; this is not clean-install evidence for another phone.

## Code inspection

`V2rayNG/app/src/main/java/com/v2ray/ang/service/CoreVpnService.kt`, `configurePerAppProxy`, passes MMKV's `PREF_PER_APP_PROXY`, `PREF_BYPASS_APPS` and `PREF_PER_APP_PROXY_SET` to `AppRoutingPlan.create`. It then invokes Android `addDisallowedApplication` or `addAllowedApplication` according to the plan. This confirms per-app routing exists, but does not establish how the three preferences are initialized. Inspect the preference initialization, AppRoutingPlan implementation and settings UI before changing defaults.

## Required behavior

On a clean beta install, preselect direct connections only for the verified official Android package IDs of Gosuslugi, Sberbank and Avito, with a clear explanation that their traffic is not protected by the VPN. All other user apps remain tunneled by default. Do not use display names, wildcard package matches, unverified package IDs or blanket domain exclusions. Do not turn off the whole tunnel when an excluded app opens. Allow the user to edit or disable the exceptions. Persist explicit user choices, including an empty exception set or disabled per-app routing. Never silently re-enable exceptions on update. For existing installs, preserve user settings rather than treating missing or empty preferences as proof of consent. Do not automatically disable Android lockdown; explain when it prevents direct connectivity. Do not weaken existing protection to make exceptions work.

## Acceptance matrix (all pending unless separately evidenced)

| ID | Scenario | Required evidence |
| --- | --- | --- |
| R01 | Clean install, all three official apps installed | Default direct-routing choices shown; each app reaches its service, unrelated test app uses verified tunnel egress |
| R02 | Clean install, one or more apps absent | VPN starts; missing package handling is safe; no broad exclusion; verify behavior after later install and tunnel restart |
| R03 | User removes an exception or disables per-app routing | Affected test traffic traverses VPN after reconnect; preference survives restart |
| R04 | User clears all exceptions | Empty choice persists across reboot and APK update; defaults not silently restored |
| R05 | Existing 2.3.16 install with manually selected applications | Signed update preserves profile, subscription and explicit routing preferences |
| R06 | Wi-Fi to mobile and mobile to Wi-Fi | Direct/tunneled paths remain as expected after reconnect |
| R07 | Always-on and OS lockdown | Document observed supported behavior; excluded apps may be blocked; no silent security-setting change |
| R08 | Invalid/unavailable packages and include mode | No unintended direct route; verify default tunnel coverage and safe handling |
| R09 | Owner and five participants | 7-day observation, individual activation, minimal consented diagnostics, reconnect and stability record; no sensitive app traffic logging |

Use a controlled test app or endpoint to verify egress; mere service reachability is insufficient to identify route. Confirm application IDs from trustworthy sources before populating defaults. Record device/API version, APK hash, signer, case ID and pass/fail without credentials or traffic contents. CI tests must cover first-run initialization and preservation of existing/explicitly empty preferences; physical Android tests are separately required.

## Release gate

No distribution, activation changes, or server modifications before a verified signed beta APK and owner approval. Do not treat this document or a successful CI build as a passed device test. Expand beyond five participants only after the agreed seven-day trial and approval.

## Build selection for 2.3.18

The proposed permanent signing workflow adds `enable_five_user_routing` (default false). Select it only for the reviewed five-user beta after verifying official package IDs and explaining the direct routes. The separate unsigned preflight on `release/beta-routing-signing-preparation` exercises the enabled build flag and checks generated release BuildConfig. This does not prove that first-run initialization or physical routing works. Existing installations must keep their preferences. Recovery selection and signing approval remain independent; the protected signing job is unchanged. No live server change or distribution is authorized by this build option.
