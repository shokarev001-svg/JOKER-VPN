#!/usr/bin/env python3
"""Native Xray HTTP/VLESS loopback experiment with an external lab supervisor.
No Android TUN, UDP tunnel, production credentials, or external traffic.
The disposable namespace supervisor changes only its own loopback qdisc.
"""
import contextlib
import hashlib
import hmac
import json
from pathlib import Path
import re
import socket
import sys
import tempfile
import time
import uuid

from xray_loopback_lab import (
    HOST, Canary, LabFailure, allocate_ports, client_config, request,
    server_config, start,
)


def require(condition, label):
    if not condition:
        raise LabFailure("assertion_failed", label)


def resources(process):
    """Linux lab-only counters for a child owned by this process."""
    require(process.poll() is None, "resource process alive")
    root = Path("/proc") / str(process.pid)
    fields = {}
    for line in (root / "status").read_text().splitlines():
        key, _, value = line.partition(":")
        if key in ("VmRSS", "Threads"):
            fields[key] = int(value.split()[0])
    result = {"rss_kib": fields["VmRSS"], "threads": fields["Threads"],
              "fds": len(list((root / "fd").iterdir()))}
    require(all(v > 0 for v in result.values()), "resource counters valid")
    return result


def run(binary):
    with tempfile.TemporaryDirectory(prefix="joker-impairment-lab-") as tmp, \
            contextlib.ExitStack() as stack, socket.socket() as unused:
        directory = Path(tmp)
        canary = stack.enter_context(Canary())
        unused.bind((HOST, 0))
        target = unused.getsockname()[1]
        server_port, client_port = allocate_ports(2)
        user = str(uuid.uuid4())
        server = start(binary, directory, "impairment_server",
                       server_config(server_port, user, canary.port), stack)
        client = start(binary, directory, "impairment_client",
                       client_config(client_port, server_port, user), stack)
        phases = ("baseline", "delay") + ("loss", "restored") * 3
        samples = []
        for index, phase in enumerate(phases, 1):
            # Strict, ordered handshake: only the external namespace
            # supervisor can apply impairment; this process is unprivileged.
            marker = f"{index} {phase}"
            print("READY " + marker, flush=True)
            require(sys.stdin.readline().strip() == marker, "phase handshake")
            before = canary.count()
            begin = time.monotonic()
            ok = request(client_port, target, canary)
            elapsed = round((time.monotonic() - begin) * 1000)
            require(server.poll() is None and client.poll() is None, "same live processes")
            if phase == "loss":
                require(not ok and canary.count() == before, "loss without canary response")
            else:
                require(ok and canary.count() > before, "fresh native response")
            if phase == "delay":
                require(elapsed >= 60, "observable delay")
            samples.append({"server": resources(server), "client": resources(client)})
            print(json.dumps({"phase": phase, "index": index, "result": "PASS",
                              "response": ok, "elapsed_ms": elapsed,
                              "same_processes": True, "resources": samples[-1],
                              "scope": "native_vless_tcp_loopback",
                              "android_vpn_verified": False}), flush=True)
        require(canary.count() == 5, "exact successful request count")
        # A finite post-recovery workload checks for obvious retained
        # resources. These are exploratory lab budgets, not device limits.
        baseline = samples[-1]
        for batch in range(3):
            for _ in range(20):
                require(request(client_port, target, canary), "post recovery request")
            time.sleep(0.5)
            samples.append({"server": resources(server), "client": resources(client)})
        require(canary.count() == 65, "exact post recovery request count")
        summary = {}
        for role in ("server", "client"):
            final = samples[-1][role]
            initial = baseline[role]
            growth = {k: final[k] - initial[k] for k in initial}
            require(growth["fds"] <= 16 and growth["threads"] <= 16 and
                    growth["rss_kib"] <= 65536, "exploratory resource budget")
            summary[role] = {"baseline": initial, "final": final,
                             "peak": {k: max(x[role][k] for x in samples) for k in initial},
                             "growth": growth}
        print(json.dumps({"result": "PASS", "scope": "native_linux_resource_observation",
                          "post_recovery_requests": 60, "resource_samples": len(samples),
                          "resources": summary, "android_vpn_verified": False}), flush=True)


def main():
    if len(sys.argv) != 3 or not re.fullmatch(r"[a-f0-9]{64}", sys.argv[2]):
        return 2
    try:
        binary = Path(sys.argv[1]).resolve()
        digest = hashlib.sha256()
        with binary.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        require(hmac.compare_digest(digest.hexdigest(), sys.argv[2]), "binary digest")
        run(binary)
        return 0
    except LabFailure as error:
        print(json.dumps({"result": "FAIL", "stage": error.stage,
                          "case": error.case}), flush=True)
        return 1
    except Exception as error:
        print(json.dumps({"result": "FAIL", "error_type": type(error).__name__}), flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
