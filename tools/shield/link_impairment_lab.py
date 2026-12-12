#!/usr/bin/env python3
"""Synthetic TCP/UDP checks inside a disposable loopback network namespace.
The CI supervisor controls netem, not this unprivileged program.
No external destinations, VPN traffic, or production credentials.
"""
import argparse
import contextlib
import json
import secrets
import socket
import time

HOST = "127.0.0.1"
TIMEOUT = 1.5


def tcp_roundtrip(token):
    with contextlib.ExitStack() as stack:
        listener = stack.enter_context(socket.socket())
        listener.bind((HOST, 0))
        listener.listen(1)
        listener.settimeout(TIMEOUT)
        client = stack.enter_context(socket.socket())
        client.settimeout(TIMEOUT)
        client.connect(listener.getsockname())
        peer, _ = listener.accept()
        stack.enter_context(peer)
        peer.settimeout(TIMEOUT)
        client.sendall(token)
        received = bytearray()
        while len(received) < len(token):
            chunk = peer.recv(len(token) - len(received))
            if not chunk:
                return False
            received.extend(chunk)
        peer.sendall(received)
        reply = bytearray()
        while len(reply) < len(token):
            chunk = client.recv(len(token) - len(reply))
            if not chunk:
                return False
            reply.extend(chunk)
        return reply == token


def udp_roundtrip(token):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        receiver.bind((HOST, 0))
        sender.bind((HOST, 0))
        receiver.settimeout(TIMEOUT)
        sender.settimeout(TIMEOUT)
        sender.sendto(token, receiver.getsockname())
        received, source = receiver.recvfrom(128)
        if received != token or source != sender.getsockname():
            return False
        receiver.sendto(received, source)
        reply, source = sender.recvfrom(128)
        return reply == token and source == receiver.getsockname()


def measure(action):
    start = time.monotonic()
    try:
        ok = action(secrets.token_bytes(32))
        result = "response" if ok else "invalid_response"
    except TimeoutError:
        result = "timeout"
    except OSError:
        result = "socket_error"
    return {"result": result, "elapsed_ms": round((time.monotonic() - start) * 1000)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("baseline", "delay", "loss", "restored"))
    args = parser.parse_args()
    reports = {"tcp": measure(tcp_roundtrip), "udp": measure(udp_roundtrip)}
    expected = "timeout" if args.phase == "loss" else "response"
    ok = all(report["result"] == expected for report in reports.values())
    if args.phase == "delay":
        # Conservative lower bound for two legs of 40ms netem delay.
        ok = ok and all(report["elapsed_ms"] >= 60 for report in reports.values())
    print(json.dumps({"phase": args.phase, "scope": "synthetic_loopback_tcp_udp",
                      "result": "PASS" if ok else "FAIL", **reports,
                      "android_vpn_verified": False}))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
