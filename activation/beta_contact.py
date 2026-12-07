"""One coarse last subscription API contact per beta invitation, not VPN telemetry."""
import sqlite3

BUCKET_SECONDS = 300


def record_beta_contact(db, owner, now):
    # Existing successful active subscription transaction only. No raw tokens,
    # IP addresses, request history or destination details.
    db.execute("SAVEPOINT beta_contact_write")
    try:
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='beta_issuance'").fetchone():
            db.execute("""
                INSERT INTO beta_contact (key_hash, owner, seen_bucket)
                SELECT b.key_hash, v.owner, ?
                FROM beta_issuance b JOIN vouchers v ON v.key_hash=b.key_hash
                WHERE v.owner=? AND v.redeemed IS NOT NULL
                ON CONFLICT(key_hash) DO UPDATE SET
                    owner=excluded.owner, seen_bucket=excluded.seen_bucket
                WHERE beta_contact.owner <> excluded.owner
                   OR beta_contact.seen_bucket < excluded.seen_bucket
            """, (now - now % BUCKET_SECONDS, owner))
    except sqlite3.Error:
        # Optional observation must not reject a valid subscription request.
        db.execute("ROLLBACK TO beta_contact_write")
    finally:
        db.execute("RELEASE beta_contact_write")
