"""Offline JPR1 bundle writer. No network, ledger, profile credentials or app signing."""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from server import DAY, validate_endpoint


def field(data):
    return struct.pack('>I', len(data)) + data


def endpoint(value):
    item = validate_endpoint(value)
    if item['port'] != 443 or ipaddress.ip_address(item['host']).is_multicast:
        raise ValueError('invalid node')
    return json.dumps(dict(item, schema=1), sort_keys=True, separators=(',', ':')).encode('ascii')


def prepare(primary, standby, scope, version, issued, expires):
    a, b = endpoint(primary), endpoint(standby)
    if any(primary[k] == standby[k] for k in ('host', 'public_key')):
        raise ValueError('duplicate node')
    if not re.fullmatch('[0-9a-f]{32}', scope):
        raise ValueError('expected non-secret opaque scope')
    if not (0 < version < 2**63 and 0 <= issued < expires < 2**63 and expires - issued <= 7 * DAY):
        raise ValueError('invalid lifetime or version')
    payload = (f'JOKER-RESERVE-V1\nscope={scope}\n'
               f'node=primary:{hashlib.sha256(a).hexdigest()}\n'
               f'node=standby:{hashlib.sha256(b).hexdigest()}\n').encode('ascii')
    record = struct.pack('>qqq', version, issued, expires) + field(payload)
    return b'JOKER-VPN-CONFIG-V1\0' + record, b'JSC1' + record, field(a) + field(b)


def bundle(parts, signature, public_pem):
    message, header, body = parts
    if not 384 <= len(signature) <= 1024:
        raise ValueError('invalid signature size')
    with tempfile.NamedTemporaryFile() as checked:
        checked.write(signature)
        checked.flush()
        subprocess.run(['openssl', 'dgst', '-sha256', '-verify', str(public_pem), '-signature',
                        checked.name], input=message, check=True, capture_output=True, timeout=10)
    return b'JPR1' + field(header + field(signature)) + body


def read_file(path, maximum):
    with path.open('rb') as handle:
        raw = handle.read(maximum + 1)
        if not 0 < len(raw) <= maximum:
            raise ValueError('invalid input size')
        return raw


def unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError('duplicate field')
    return dict(pairs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('primary', 'standby', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    for name in ('version', 'issued', 'expires'):
        parser.add_argument('--' + name, type=int, required=True)
    parser.add_argument('--scope', required=True)
    parser.add_argument('--signature', type=Path)
    parser.add_argument('--public-pem', type=Path)
    args = parser.parse_args()
    if bool(args.signature) != bool(args.public_pem):
        parser.error('signature and public PEM must be supplied together')
    try:
        nodes = [json.loads(read_file(p, 2048), object_pairs_hook=unique)
                 for p in (args.primary, args.standby)]
        parts = prepare(*nodes, args.scope, args.version, args.issued, args.expires)
        result = parts[0] if not args.signature else bundle(
            parts, read_file(args.signature, 1024), args.public_pem)
        with os.fdopen(os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as out:
            out.write(result)
    except (TypeError, ValueError, OSError, RecursionError, subprocess.SubprocessError):
        parser.error('invalid input, signature or output path')


if __name__ == '__main__':
    main()
