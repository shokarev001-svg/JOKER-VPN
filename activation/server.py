"""Subscription ledger. Run behind a TLS proxy; administration is local CLI only."""
import argparse
import base64
import hashlib
import ipaddress
import json
import math
import os
import re
import secrets
import sqlite3
import time
import uuid
from admin_audit import record_action
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

DAY = 86400
TOKEN = re.compile(r"[0-9a-f]{64}")
KEY = re.compile(r"JOKER-[A-F0-9]{48}")
RECOVERY_CODE = re.compile(r"JOKER-R-[A-F0-9]{64}")


class Rejected(Exception):
    pass


class ProfileUnavailable(Exception):
    pass


def validate_endpoint(value):
    """Accept only client parameters; never publish arbitrary server configuration."""
    fields = {'host', 'port', 'network', 'security', 'sni', 'public_key', 'short_id', 'flow'}
    if not isinstance(value, dict) or set(value) != fields:
        raise ValueError('Invalid public endpoint fields')
    if not isinstance(value['host'], str):
        raise ValueError('Expected a public server IPv4')
    address = ipaddress.ip_address(value['host'])
    if address.version != 4 or not address.is_global:
        raise ValueError('Expected a public server IP')
    if type(value['port']) is not int or not 1 <= value['port'] <= 65535:
        raise ValueError('Invalid port')
    if value['network'] != 'tcp' or value['security'] != 'reality' or value['flow'] not in ('', 'xtls-rprx-vision'):
        raise ValueError('Unsupported transport')
    sni = value['sni']
    if not isinstance(sni, str) or len(sni) > 253 or not all(
        re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', label)
        for label in sni.split('.')
    ):
        raise ValueError('Invalid SNI')
    key = value['public_key']
    if not isinstance(key, str) or not re.fullmatch(r'[A-Za-z0-9_-]{43}', key):
        raise ValueError('Invalid public key')
    raw = base64.urlsafe_b64decode(key + '=')
    if len(raw) != 32 or base64.urlsafe_b64encode(raw).decode().rstrip('=') != key:
        raise ValueError('Invalid public key encoding')
    short_id = value['short_id']
    if not isinstance(short_id, str) or not re.fullmatch(r'(?:[0-9a-f]{2}){0,8}', short_id):
        raise ValueError('Invalid short ID')
    return dict(value)


class Ledger:
    def __init__(self, path, clock=time.time, endpoint=None, self_recovery_enabled=False, standby=None):
        self.path, self.clock = str(path), clock
        self.self_recovery_enabled = self_recovery_enabled
        self.endpoint = validate_endpoint(endpoint) if endpoint is not None else None
        self.standby = validate_endpoint(standby) if standby is not None else None
        if self.standby is not None:
            if (self.endpoint is None or self.endpoint['host'] == self.standby['host']
                    or self.endpoint['public_key'] == self.standby['public_key']
                    or any(e['port'] != 443 or ipaddress.IPv4Address(e['host']).is_multicast
                           for e in (self.endpoint, self.standby))):
                raise ValueError('Expected distinct public TCP 443 nodes with separate keys')
        with self.connect() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS members (
                    token_hash TEXT PRIMARY KEY, expires INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS vouchers (
                    key_hash TEXT PRIMARY KEY, days INTEGER NOT NULL,
                    redeem_before INTEGER NOT NULL, owner TEXT, redeemed INTEGER);
                CREATE TABLE IF NOT EXISTS vpn_credentials (
                    token_hash TEXT PRIMARY KEY REFERENCES members(token_hash),
                    uuid TEXT NOT NULL UNIQUE);
                CREATE TABLE IF NOT EXISTS revoked_tokens (
                    token_hash TEXT PRIMARY KEY, revoked_at INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS membership_recovery_codes (
                    code_hash TEXT PRIMARY KEY, owner TEXT NOT NULL UNIQUE);
            ''')
            # Additive migration: preserve membership dates and redeemed vouchers.
            db.execute('BEGIN IMMEDIATE')
            for (owner,) in db.execute('SELECT token_hash FROM members WHERE token_hash NOT IN (SELECT token_hash FROM vpn_credentials)').fetchall():
                db.execute('INSERT INTO vpn_credentials VALUES (?, ?)', (owner, str(uuid.uuid4())))

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=10, uri=getattr(self, '_uri', False))
        try:
            with db:
                yield db
        finally:
            db.close()

    @staticmethod
    def digest(value):
        return hashlib.sha256(value.encode('ascii')).hexdigest()

    def issue(self, days, valid_days=90):
        if not 1 <= days <= 365 or not 1 <= valid_days <= 365:
            raise ValueError('Duration must be 1..365 days')
        key = 'JOKER-' + secrets.token_hex(24).upper()
        with self.connect() as db:
            db.execute('INSERT INTO vouchers VALUES (?, ?, ?, NULL, NULL)',
                       (self.digest(key), days, int(self.clock()) + valid_days * DAY))
        return key

    def transfer_membership(self, old_owner, new_owner):
        """Local administrator only; ownership must be independently verified first."""
        if any(not isinstance(value, str) or not TOKEN.fullmatch(value)
               for value in (old_owner, new_owner)) or old_owner == new_owner:
            raise ValueError("invalid transfer")
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            now = int(self.clock())
            return self._transfer_in_transaction(db, old_owner, new_owner, now)

    @staticmethod
    def _transfer_in_transaction(db, old_owner, new_owner, now):
        if old_owner == new_owner:
            return False
        row = db.execute("SELECT expires FROM members WHERE token_hash=?", (old_owner,)).fetchone()
        if row is None or row[0] <= now:
            return False
        if db.execute("SELECT 1 FROM members WHERE token_hash=?", (new_owner,)).fetchone():
            return False
        if db.execute("SELECT 1 FROM revoked_tokens WHERE token_hash IN (?,?)",
                      (old_owner,new_owner)).fetchone():
            return False
        if not db.execute("SELECT 1 FROM vpn_credentials WHERE token_hash=?", (old_owner,)).fetchone():
            return False
        db.execute("INSERT INTO members VALUES (?,?)", (new_owner,row[0]))
        db.execute("INSERT INTO vpn_credentials VALUES (?,?)", (new_owner,str(uuid.uuid4())))
        db.execute("UPDATE vouchers SET owner=? WHERE owner=?", (new_owner,old_owner))
        db.execute("DELETE FROM vpn_credentials WHERE token_hash=?", (old_owner,))
        # Old administrator-only ledgers may not have the optional recovery table.
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='membership_recovery_codes'").fetchone():
            db.execute("DELETE FROM membership_recovery_codes WHERE owner=?", (old_owner,))
        db.execute("DELETE FROM members WHERE token_hash=?", (old_owner,))
        db.execute("INSERT INTO revoked_tokens VALUES (?,?)", (old_owner,now))
        record_action(db, "MEMBERSHIP_TRANSFERRED", now)
        return True

    def issue_recovery_code(self, token):
        """Generate a high-entropy one-use credential for an authenticated active member."""
        if not self.self_recovery_enabled:
            raise Rejected('recovery_disabled')
        if not isinstance(token, str) or not TOKEN.fullmatch(token):
            raise Rejected('invalid_token')
        owner = self.digest(token)
        code = 'JOKER-R-' + secrets.token_hex(32).upper()
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            now = int(self.clock())
            row = db.execute('SELECT expires FROM members WHERE token_hash=?', (owner,)).fetchone()
            if not row or row[0] <= now or db.execute(
                    'SELECT 1 FROM revoked_tokens WHERE token_hash=?', (owner,)).fetchone():
                raise Rejected('recovery_unavailable')
            db.execute('DELETE FROM membership_recovery_codes WHERE owner=?', (owner,))
            db.execute('INSERT INTO membership_recovery_codes VALUES (?,?)', (self.digest(code), owner))
        return {'recovery_code': code}

    def recover_membership(self, token, code):
        """Transfer once, atomically; the destination token must not own a membership."""
        if not self.self_recovery_enabled:
            raise Rejected('recovery_disabled')
        if not isinstance(token, str) or not TOKEN.fullmatch(token):
            raise Rejected('invalid_token')
        if not isinstance(code, str) or not RECOVERY_CODE.fullmatch(code):
            raise Rejected('recovery_unavailable')
        target = self.digest(token)
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            now = int(self.clock())
            code_hash = self.digest(code)
            row = db.execute('SELECT owner FROM membership_recovery_codes WHERE code_hash=?',
                             (code_hash,)).fetchone()
            if not row or not self._transfer_in_transaction(db, row[0], target, now):
                raise Rejected('recovery_unavailable')
            db.execute('DELETE FROM membership_recovery_codes WHERE code_hash=?', (code_hash,))
        # If a response is lost, the destination can query status with its existing token.
        return {'status': 'transferred'}


    def rotate_profile(self, owner):
        """Local administrator only. Rotate UUID without changing subscription dates."""
        if not isinstance(owner, str) or not TOKEN.fullmatch(owner):
            raise ValueError("invalid owner hash")
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT expires FROM members WHERE token_hash=?", (owner,)).fetchone()
            if row is None or row[0] <= int(self.clock()):
                return False
            # Keep the existing owner and redemption history; never disclose the new UUID here.
            changed = db.execute("UPDATE vpn_credentials SET uuid=? WHERE token_hash=?",
                                 (str(uuid.uuid4()), owner)).rowcount == 1
            if changed:
                record_action(db, "PROFILE_ROTATED", int(self.clock()))
            return changed

    def status(self, token, key=None, include_profile=False):
        if not isinstance(token, str) or not TOKEN.fullmatch(token):
            raise Rejected('invalid_token')
        if key is not None and (not isinstance(key, str) or not KEY.fullmatch(key)):
            raise Rejected('invalid_key')
        owner = self.digest(token)
        with self.connect() as db:
            # One transaction prevents concurrent redemption and lost extensions.
            db.execute('BEGIN IMMEDIATE')
            now = int(self.clock())
            if db.execute("SELECT 1 FROM revoked_tokens WHERE token_hash=?", (owner,)).fetchone():
                raise Rejected('revoked_token')
            row = db.execute('SELECT expires FROM members WHERE token_hash=?', (owner,)).fetchone()
            expires = row[0] if row else 0
            if key is not None:
                voucher = db.execute('SELECT days, redeem_before, owner FROM vouchers WHERE key_hash=?',
                                     (self.digest(key),)).fetchone()
                if not voucher:
                    raise Rejected('invalid_key')
                days, redeem_before, used_by = voucher
                if used_by is not None and used_by != owner:
                    raise Rejected('used_key')
                if used_by is None:
                    if redeem_before <= now:
                        raise Rejected('expired_key')
                    expires = max(now, expires) + days * DAY
                    db.execute('INSERT INTO members VALUES (?, ?) ON CONFLICT(token_hash) DO UPDATE SET expires=excluded.expires',
                               (owner, expires))
                    db.execute('UPDATE vouchers SET owner=?, redeemed=? WHERE key_hash=?',
                               (owner, now, self.digest(key)))
                    db.execute('INSERT OR IGNORE INTO vpn_credentials VALUES (?, ?)',
                               (owner, str(uuid.uuid4())))
                # Retrying after a lost response never grants the days twice.
            result = {'server_time': now, 'expires_at': expires,
                      'remaining_days': math.ceil(max(0, expires - now) / DAY),
                      'status': 'active' if expires > now else ('expired' if expires else 'inactive')}
            if include_profile:
                result['vpn'] = None
                if expires > now:
                    if self.endpoint is None:
                        raise ProfileUnavailable()
                    credential = db.execute('SELECT uuid FROM vpn_credentials WHERE token_hash=?', (owner,)).fetchone()
                    if not credential:
                        raise ProfileUnavailable()
                    try:
                        identity = uuid.UUID(credential[0])
                    except (ValueError, TypeError, AttributeError):
                        raise ProfileUnavailable() from None
                    if identity.version != 4 or str(identity) != credential[0]:
                        raise ProfileUnavailable()
                    result['vpn'] = dict(self.endpoint, schema=1, id=str(identity))
                    if self.standby is not None:
                        # Same active member on both nodes. Never distribute another
                        # credential, an API origin, or a general-purpose routing config.
                        result['standby'] = dict(self.standby, schema=1)
            return result


def handler(ledger):
    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(10)

        def log_message(self, *_args):
            pass  # Never log credentials, request bodies or URLs.

        def reply(self, status, body):
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            recovery_paths = ('/v1/recovery/issue', '/v1/recovery/redeem')
            if self.path in recovery_paths and not getattr(ledger, 'self_recovery_enabled', False):
                return self.reply(404, {'error': 'not_found'})
            if self.path not in ('/v1/status', '/v1/redeem', *recovery_paths):
                return self.reply(404, {'error': 'not_found'})
            try:
                size = int(self.headers.get('Content-Length', '0'))
                if not 0 < size <= 1024 or self.headers.get('Transfer-Encoding'):
                    return self.reply(400, {'error': 'invalid_request'})
                auth = self.headers.get('Authorization', '')
                if not auth.startswith('Bearer '):
                    return self.reply(401, {'error': 'invalid_token'})
                payload = json.loads(self.rfile.read(size))
                if not isinstance(payload, dict):
                    raise ValueError()
                if self.path == '/v1/recovery/issue':
                    if payload:
                        raise ValueError()
                    return self.reply(200, ledger.issue_recovery_code(auth[7:]))
                if self.path == '/v1/recovery/redeem':
                    if set(payload) != {'recovery_code'}:
                        raise ValueError()
                    return self.reply(200, ledger.recover_membership(auth[7:], payload['recovery_code']))
                key = payload.get('key', '') if self.path == '/v1/redeem' else None
                include_profile = payload.get('include_profile', False)
                if type(include_profile) is not bool or (include_profile and self.path != '/v1/status'):
                    raise ValueError()
                return self.reply(200, ledger.status(auth[7:], key, include_profile))
            except Rejected as error:
                return self.reply(400, {'error': str(error)})
            except (ValueError, UnicodeError):
                return self.reply(400, {'error': 'invalid_request'})
            except sqlite3.Error:
                return self.reply(503, {'error': 'temporarily_unavailable'})
            except ProfileUnavailable:
                return self.reply(503, {'error': 'profile_unavailable'})
    return Handler


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument('--database', default='/var/lib/joker-activation/ledger.sqlite3')
    sub = parser.add_subparsers(dest='command', required=True)
    issue = sub.add_parser('issue')
    issue.add_argument('--days', type=int, required=True)
    issue.add_argument('--valid-days', type=int, default=90)
    rotate = sub.add_parser('rotate-profile', help='Local administrator only; owner hash is read from stdin')
    rotate.add_argument('--confirm', action='store_true', required=True)
    transfer = sub.add_parser('transfer-membership', help='Local verified administrator only; old and new owner hashes from stdin')
    transfer.add_argument('--confirm', action='store_true', required=True)
    serve = sub.add_parser('serve')
    serve.add_argument('--port', type=int, default=8088)
    serve.add_argument('--enable-self-recovery', action='store_true', help='Staging only until recovery acceptance gates pass')
    serve.add_argument('--endpoint', default='/etc/joker-activation/vpn-endpoint.json')
    serve.add_argument('--standby-endpoint', help='Optional public parameters of a separately provisioned node')
    args = parser.parse_args()
    if args.command in ('rotate-profile', 'transfer-membership'):
        # Refuse to create an empty ledger or run migrations for an admin operation.
        import sys
        owner = sys.stdin.readline(66).strip()
        transferring = args.command == 'transfer-membership'
        target = sys.stdin.readline(66).strip() if transferring else None
        rejected = "MEMBERSHIP_TRANSFER_REJECTED" if transferring else "PROFILE_ROTATION_REJECTED"
        if not TOKEN.fullmatch(owner) or (transferring and not TOKEN.fullmatch(target)):
            print(rejected)
            return 1
        path = Path(args.database)
        try:
            if not path.is_file() or path.is_symlink() or path.stat().st_mode & 0o077:
                raise ValueError("private existing ledger required")
            # Avoid constructor migrations; use the existing ledger schema in mode=rw.
            ledger = Ledger.__new__(Ledger)
            ledger.path, ledger.clock = path.absolute().as_uri() + "?mode=rw", time.time
            ledger._uri = True
            changed = ledger.transfer_membership(owner,target) if transferring else ledger.rotate_profile(owner)
            if changed:
                print("MEMBERSHIP_TRANSFERRED_SYNC_REQUIRED" if transferring else "PROFILE_ROTATED_SYNC_REQUIRED")
                return 0
        except (OSError, sqlite3.Error, ValueError):
            pass
        print(rejected)
        return 1
    Path(args.database).parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    endpoint = None
    if args.command == 'serve' and Path(args.endpoint).exists():
        endpoint = json.loads(Path(args.endpoint).read_text())
    standby = None
    if args.command == 'serve' and args.standby_endpoint:
        standby = json.loads(Path(args.standby_endpoint).read_text())
    ledger = Ledger(args.database, endpoint=endpoint, standby=standby,
                    self_recovery_enabled=getattr(args, 'enable_self_recovery', False))
    if args.command == 'issue':
        print(ledger.issue(args.days, args.valid_days))
    else:
        ThreadingHTTPServer(('127.0.0.1', args.port), handler(ledger)).serve_forever()


if __name__ == '__main__':
    raise SystemExit(main())
