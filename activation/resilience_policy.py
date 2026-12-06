"""Offline technical recovery recommendations; no changes to live routing."""
from dataclasses import dataclass
from capacity_planner import Node, plan

MAX_AGE = 90
MIN_FAILURES = 3

@dataclass(frozen=True)
class Health:
    node: Node
    failures: int
    successes: int
    rights_current: bool
    approved: bool
    legal_hold: bool = False

    def __post_init__(self):
        if not isinstance(self.node, Node):
            raise ValueError("invalid node")
        if any(type(x) is not int or x < 0 for x in (self.failures, self.successes)):
            raise ValueError("invalid probe counts")
        if self.failures and self.successes:
            raise ValueError("contradictory consecutive probe counts")
        if any(type(x) is not bool for x in (self.rights_current, self.approved, self.legal_hold)):
            raise ValueError("invalid flags")

def recommend(primary, reserves, *, now, subscription_valid,
              technical_fault_confirmed, administrative_hold=False):
    """Requires verified fault and fresh probes. Does not authorize a connection."""
    if any(type(x) is not bool for x in (subscription_valid, technical_fault_confirmed, administrative_hold)):
        raise ValueError("invalid authorization")
    if type(now) is not int or now < 0:
        raise ValueError("invalid clock")
    reserves = tuple(reserves)
    names = [h.node.name for h in (primary, *reserves)]
    if len(set(names)) != len(names):
        raise ValueError("duplicate node")
    def fresh(h):
        return 0 <= now-h.node.observed_at <= MAX_AGE
    def result(action, reason, node=None):
        return {"action": action, "reason": reason, "node": node}
    if not subscription_valid:
        return result("hold", "invalid_subscription")
    if administrative_hold or primary.legal_hold:
        return result("hold", "administrative_hold")
    if not primary.approved or not primary.rights_current:
        return result("review", "primary_authorization_unknown")
    if not fresh(primary):
        return result("review", "stale_primary")
    if primary.successes and primary.node.state == "ready":
        return result("keep", "primary_healthy", primary.node.name)
    if not technical_fault_confirmed or primary.failures < MIN_FAILURES:
        return result("review", "fault_unconfirmed")
    candidates = [h.node for h in reserves if fresh(h) and h.approved
                  and h.rights_current and not h.legal_hold
                  and h.successes >= 2]
    selected = plan(candidates, now)["node"]
    if selected is None:
        return result("review", "no_eligible_reserve")
    return result("recommend_reserve", "confirmed_technical_fault", selected)
