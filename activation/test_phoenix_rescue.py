import base64
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from phoenix_rescue import prepare, unique
from test_profile import ENDPOINT

SECOND = dict(ENDPOINT, host='1.1.1.1', sni='two.example',
              public_key=base64.urlsafe_b64encode(bytes(range(1, 33))).decode().rstrip('='))
SCRIPT = Path(__file__).with_name('phoenix_rescue.py')


def fixture(root):
    def run(*args, **kwargs):
        return subprocess.run(args, cwd=root, capture_output=True, check=True, **kwargs).stdout
    (root / 'a').write_text(json.dumps(ENDPOINT))
    (root / 'b').write_text(json.dumps(SECOND))
    cli = (sys.executable, str(SCRIPT.resolve()), '--primary', 'a', '--standby', 'b', '--version', '7',
           '--scope', 'a' * 32, '--issued', '100', '--expires', '300')
    run(*cli, '--output', 'request')
    run('openssl', 'genpkey', '-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:3072', '-out', 'temporary')
    run('openssl', 'pkey', '-in', 'temporary', '-pubout', '-out', 'public')
    run('openssl', 'dgst', '-sha256', '-sign', 'temporary', '-out', 'signature', 'request')
    (root / 'temporary').unlink()
    signed = (*cli, '--public-pem', 'public', '--signature', 'signature')
    run(*signed, '--output', 'fixture')
    return signed, run('openssl', 'pkey', '-pubin', '-in', 'public', '-outform', 'DER')


class RescueTest(unittest.TestCase):
    def test_offline_signature_required_and_bound_to_both_public_nodes(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            cli, _ = fixture(root)
            result = (root / 'fixture').read_bytes()
            self.assertTrue(result.startswith(b'JPR1'))
            self.assertLess(len(result), 4096)
            self.assertNotIn(b'"id"', result)
            self.assertNotIn(b'token', result)
            self.assertEqual((root / 'fixture').stat().st_mode & 0o777, 0o600)
            for name in ('fixture', 'changed'):
                if name == 'changed':
                    (root / 'a').write_text(json.dumps(dict(ENDPOINT, sni='changed.example')))
                proc = subprocess.run([*cli, '--output', name], cwd=root, capture_output=True)
                self.assertNotEqual(proc.returncode, 0)
            self.assertFalse((root / 'changed').exists())
            self.assertEqual((root / 'fixture').read_bytes(), result)

    def test_allowlist_and_unique_keys(self):
        for changes in [dict(host=ENDPOINT['host']), dict(public_key=ENDPOINT['public_key']),
                        dict(id='not allowed'), dict(token='not allowed'), dict(privateKey='unexpected'),
                        dict(port=80), dict(host='127.0.0.1'), dict(host='224.1.2.3')]:
            with self.assertRaises(ValueError):
                prepare(ENDPOINT, dict(SECOND, **changes), 'a' * 32, 7, 100, 300)
        with self.assertRaises(ValueError):
            json.loads('{"host":1,"host":2}', object_pairs_hook=unique)

    def test_lifetime_and_scope(self):
        for values in [('a' * 32, 7, 100, 604901), ('a' * 32, 7, 101, 101),
                       ('a' * 32, 0, 10, 20), ('invalid', 1, 10, 20)]:
            with self.assertRaises(ValueError):
                prepare(ENDPOINT, SECOND, *values)
