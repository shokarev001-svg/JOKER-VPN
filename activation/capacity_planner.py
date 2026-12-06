"""Offline capacity recommendations, not live routing or slot reservations."""
from dataclasses import dataclass

@dataclass(frozen=True)
class Node:
    name: str
    capacity: int
    assigned: int
    cpu: int
    memory: int
    network: int
    observed_at: int
    state: str = "ready"

    def __post_init__(self):
        if not isinstance(self.name, str) or not self.name:
            raise ValueError("invalid node ID")
        values = (self.capacity, self.assigned, self.cpu, self.memory, self.network, self.observed_at)
        if any(type(x) is not int or x < 0 for x in values):
            raise ValueError("invalid metric")
        if not self.capacity or max(self.cpu, self.memory, self.network) > 100:
            raise ValueError("invalid capacity")
        if self.state not in ("ready", "offline", "draining"):
            raise ValueError("invalid state")

    @property
    def load(self):
        return max(self.cpu, self.memory, self.network,
                   (100*self.assigned + self.capacity-1)//self.capacity)

def plan(nodes, now):
    if type(now) is not int or now < 0:
        raise ValueError("invalid clock")
    statuses = {}
    eligible = []
    for n in nodes:
        if n.name in statuses:
            raise ValueError("duplicate node")
        if not 0 <= now-n.observed_at <= 90:
            status = "stale"
        elif n.state != "ready":
            status = n.state
        elif n.load >= 85:
            status = "stop"
        elif n.load >= 70:
            status = "warning"
        else:
            status = "ready"
        statuses[n.name] = status
        if status in ("ready", "warning") and 100*(n.assigned+1) <= 84*n.capacity:
            eligible.append(n)
    selected = min(eligible, key=lambda n: (n.load,n.name), default=None)
    return {"node": selected.name if selected else None, "statuses": statuses,
            "review": not eligible or any(s != "ready" for s in statuses.values())}
