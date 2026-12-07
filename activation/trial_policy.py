"""Server-side FREE entitlement policy; not yet wired to VPN traffic enforcement."""
from dataclasses import dataclass

TRIAL_SECONDS = 72 * 60 * 60
TRIAL_BYTES = 1_000_000_000
TRIAL_RATE_BPS = 2_000_000

@dataclass(frozen=True)
class TrialDecision:
    allowed: bool
    reason: str
    remaining_seconds: int
    remaining_bytes: int
    max_rate_bps: int

def evaluate_trial(*, started_at, now, uploaded_bytes, downloaded_bytes):
    """Use authoritative server timestamps and cumulative bytes in both directions."""
    values = (started_at, now, uploaded_bytes, downloaded_bytes)
    if any(type(x) is not int or x < 0 for x in values) or now < started_at:
        raise ValueError("invalid trial telemetry")
    remaining_seconds = max(0, TRIAL_SECONDS - (now - started_at))
    remaining_bytes = max(0, TRIAL_BYTES - uploaded_bytes - downloaded_bytes)
    reason = "expired" if remaining_seconds == 0 else (
        "quota_exhausted" if remaining_bytes == 0 else "active")
    return TrialDecision(reason == "active", reason, remaining_seconds,
                         remaining_bytes, TRIAL_RATE_BPS if reason == "active" else 0)
