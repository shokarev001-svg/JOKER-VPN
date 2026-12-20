# BLACK SHIELD V1 — acceptance evidence protocol

This protocol evaluates ordinary VPN reliability and privacy; it does not establish a universal ability to bypass network restrictions.

## Trial design
- Record the exact signed baseline and candidate APK hashes, device OS version, and test period before starting.
- Use authorized test devices and infrastructure. Separate Wi-Fi and mobile observations and each independently tested network. Obtain local authorization and comply with applicable rules.
- Pair trials under comparable conditions. Randomize the baseline/candidate order where practical; use the same independent application-level success criterion and timeout. Do not treat a TCP listener, a connected icon, or CI success as a working tunnel.
- Record every scheduled attempt, including failures and unperformed attempts, rather than selecting successful examples. Exclude personally identifying information, endpoint addresses, credentials and traffic contents from shared reports.
- Test DNS and traffic privacy and subscription retention independently, including failure and restart cases.
- The initial target is seven days, at least 99% observed candidate success per tested network, and no observed privacy or subscription failures. Report counts and uncertainty; repeated tests on a single device/network are not independent population evidence.

## Reporting
For each tested network report paired counts: both pass, baseline only, candidate only, both fail, and incomplete. Report each version's observed success rate with denominators and the number of incomplete trials. Do not combine different networks into a single reliability claim.
A differential outcome alone does not establish the mechanism of a network failure. Distinguish independent evidence of external restrictions from ordinary faults and from unverified hypotheses.
A claim is limited to the named test period and sampled conditions. Any missing signed build, device test, independent reachability evidence or privacy/subscription check remains an explicit blocker. No claim of guaranteed availability, universal resistance or future performance is warranted.
