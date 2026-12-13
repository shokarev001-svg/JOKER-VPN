# JOKER REFERRAL (JOKER BONUS) — official release requirements

Status: design only, disabled in closed beta. No payments, payouts or real bonus credits yet.

## Owner-approved product rewards (2026-12-13)
- Referrer: seven subscription days for each eligible referred customer's first settled purchase.
- New customer: three extra subscription days after their first eligible settled purchase.
- No reward for registration, free beta keys, renewals, repeated webhooks or self-referrals.
- No numerical limit on legitimate qualifying invited customers; each distinct eligible first paid purchase can earn one reward pair. Five qualifying invites earn 35 days and ten earn 70 days, not additional milestone bonuses.
- The 7/3-day product policy is approved for development, not enabled. Release still requires unit economics, minimum qualifying tariff, refund rules, and legal review.

## Account and attribution
The current activation installation token is not a recoverable customer account or verified person. Before launch, implement recoverable accounts, then bind subscriptions and referral identity to the account. Use opaque random public referral codes, never a VPN UUID, activation voucher or bearer token. A new customer may select one referrer before the first purchase; no retroactive or self attribution. Account linkage, purchase eligibility and fraud reviews are server-authoritative.

## Data and transaction design
Separate account, referral code, attribution, settled purchase and reward ledger tables. Use foreign keys, unique attribution per referred account, unique provider transaction/event IDs, and a unique first-purchase reward pair per referred account. Record tariff and rule version, reward days, timestamps and status. Webhooks must be verified by the selected payment provider's official scheme, checked against server-side order currency, amount and state; never accept a client claim of payment. Keep reward accrual pending through the defined refund/fraud review period, then credit both accounts atomically. Duplicate or concurrent events must not extend days twice. Refund and chargeback rules, including reversal of credited time, must be specified before enabling; no negative expiry or arbitrary deletion of existing paid time. Use UTC server time and integer days.

## App
JOKER REFERRAL screen: invite code, share link/QR, counts of pending and credited invites, bonus days and history. No other customers' identifying details. Use the existing JOKER visual theme until the official redesign. Feature flag defaults off until tested. No cash partner rewards in version 1.0.

## Acceptance checks
Self referral; duplicate code; attribution race; two concurrent first purchases; invalid signature; duplicate/reordered payment callbacks; wrong amount/currency; failed/refunded/charged-back orders; test vouchers; replay after restart; active and expired subscription extension; account recovery; private data and logs; transaction rollback and migration/backups. Test in payment sandbox only before real payment activation.

## Release order
Closed beta five people (VPN only) -> stable subscriptions and recovery -> payment sandbox and legal/privacy review -> referral ledger and abuse tests -> official UI and gated release. Approved product policy is not a live offer or guaranteed reward until official release. Expanded free beta of 20–50 participants stays referral-free.

## Owner-only reporting and automatic activation
- The subscriber sees only their own public referral code/link, aggregate counts and reward history. No administrative UI, privileged endpoint credentials or other subscriber data in the APK.
- The separate owner-only JOKER CONTROL CENTER reports aggregate qualifying purchases, pending/credited/reversed rewards, days and fraud-review status. Restrict access server-side, record privileged actions and avoid raw payment-card data.
- Paid subscriptions activate automatically once a verified eligible payment is recorded. Repeated notifications and renewals never create another first-purchase reward. Free beta remains seven-day single-use invitations; the three-day trial is independent and earns no referral reward.
- New independent commercial backend implementation should live in a separate access-controlled repository subject to the licensing boundary in activation/COMMERCIAL_BOUNDARY.md. This public design contains no production secrets, billing credentials or proprietary implementation.
