# Five-member beta monitor

Opt-in local administrator panel displays five invitation slots, entitlement status, remaining days and duplicate redemption warnings. The slot number follows issuance order, not a person's identity. It is not a session or traffic monitor. No token, key, UUID, owner digest, destination or user traffic is displayed. The database is opened read-only; missing or inconsistent data is unknown. A duplicate owner means two invitations were used for one subscription, not proof of two devices.

Deployment gate: run full activation regression, verify the existing admin-only access, inspect all five slots on staging, then authorize deployment separately. Do not generate real keys or modify a live ledger during testing. Individual connection activity and aggregate byte counters need a separate privacy-preserving implementation and validation. Direct support reports are not correlated to slots by this change.
