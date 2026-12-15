"""Prototype API admission guard; no firewall or network changes.

Process-local, bounded fixed-window limits. Call after authentication with a
trusted opaque principal ID (not a raw header or IP). Apply separate edge
limits before authentication. Multi-worker deployment needs a shared limiter.
"""
import math
import re
import threading
import time
from dataclasses import dataclass

@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    retry_after: int = 0

class AdmissionGuard:
    def __init__(self, *, global_limit=120, principal_limit=10,
                 max_principals=256, window_seconds=60, clock=time.monotonic):
        values = (global_limit, principal_limit, max_principals, window_seconds)
        if any(type(x) is not int or x <= 0 for x in values):
            raise ValueError("limits must be positive integers")
        if principal_limit > global_limit or max_principals > 100000:
            raise ValueError("invalid limit relationship")
        self.global_limit = global_limit
        self.principal_limit = principal_limit
        self.max_principals = max_principals
        self.window_seconds = window_seconds
        self.clock = clock
        self.lock = threading.Lock()
        self.start = None
        self.last = None
        self.total = 0
        self.counts = {}

    def admit(self, principal):
        if not isinstance(principal, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", principal):
            return Decision(False, "invalid_principal")
        with self.lock:
            now = self.clock()
            if not isinstance(now, (int, float)) or not math.isfinite(now) or now < 0:
                return Decision(False, "clock_invalid")
            if self.last is not None and now < self.last:
                return Decision(False, "clock_invalid")
            self.last = now
            if self.start is None or now - self.start >= self.window_seconds:
                self.start = now
                self.total = 0
                self.counts.clear()
            retry = max(1, math.ceil(self.window_seconds - (now - self.start)))
            if self.total >= self.global_limit:
                return Decision(False, "global_limit", retry)
            count = self.counts.get(principal, 0)
            if count >= self.principal_limit:
                return Decision(False, "principal_limit", retry)
            if principal not in self.counts and len(self.counts) >= self.max_principals:
                return Decision(False, "capacity_limit", retry)
            self.counts[principal] = count + 1
            self.total += 1
            return Decision(True, "admitted")
