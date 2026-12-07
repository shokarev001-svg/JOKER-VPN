# Beta subscription contact

For each issued beta invitation, retain only the last successful active subscription API contact, rounded down to five minutes. This includes redemption/status calls and does not prove a VPN tunnel is connected. No IP, destination, history, raw key or token is recorded. The timestamp is shown only in the authenticated opt-in local panel for active members. Following membership transfer, the old timestamp is not displayed until the new owner contacts the API. An older database without the optional table displays no data. No app API response fields change.

Before rollout, inform testers about this limited administrative data, verify backups and regression tests, then check on staging. No traffic metering, online/offline claim, server deployment or new background requests are part of this change.
