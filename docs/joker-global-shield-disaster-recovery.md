# GLOBAL SHIELD — Disaster recovery procedure (draft)
No production changes authorized by this document. Do not copy private keys, client identifiers, database dumps or backup contents into GitHub, CI logs or support chats.

## Backup scope and objectives
Inventory actual activation/subscription database, credential store, Xray configuration, deployment definitions, and service versions using authorized server access. Do not assume container names or volume paths. Preserve existing subscriber entitlements and revocations. Proposed beta targets: recovery point 24 hours, recovery time 2 hours, subject to restoration drills.

## Creation and storage
Use a consistent database-native snapshot, not an uncoordinated copy of a live DB. Use vetted authenticated encryption or recipient-based backup tooling with separate offline recovery keys, and an authenticated manifest containing version, timestamp and encrypted artifact digest. Store encrypted copies in an independent restricted storage account. Restrict backup worker permissions; never delete the last verified usable copy. Alert on missed backups. Keep retention and credential revocation policy explicit.

## Recovery
1. Freeze unsafe writes if necessary; preserve production data and capture an incident record.
2. Select a verified backup and authenticate the manifest with a trusted key. Reject stale or unapproved snapshots. Verify ciphertext integrity using backup_integrity.py on a protected local copy. Verification is not authentication by itself.
3. Decrypt into an isolated restricted staging environment using approved tooling. Use the same immutable verified copy, not a mutable path reopened after verification. Never restore untrusted archive paths or follow symlinks.
4. Verify schema, subscriber entitlement counts, expiry and revocation records. Reconcile changes since the backup; never silently resurrect revoked access or overwrite newer records. Preserve existing keys only if not compromised.
5. Exercise service health, authenticated test tunnel, access control, and traffic privacy checks with synthetic/test accounts. Obtain explicit deployment approval and retain rollback copy.
6. Restore service through an approved controlled cutover. Monitor results and document recovery time.
## Outstanding
Real source paths, database snapshot mechanism, encryption, key custody, offsite storage, scheduling and a restore drill are not implemented. This commit contains only the integrity primitive and its tests plus this runbook.
