import contextlib
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import configure_endpoint
from vpn_sync import email_for


class EndpointCheckSnapshotsTest(unittest.TestCase):
    def test_check_health_observes_endpoint_replaced_during_xray_read(self):
        endpoint = {
            'host': '8.8.8.8', 'port': 443, 'network': 'tcp',
            'security': 'reality', 'sni': 'example.invalid',
            'public_key': 'A' * 43, 'short_id': '', 'flow': '',
        }
        identity = 'fd78901e-fc9c-4c9d-a6f4-2a83a434590b'
        runtime = json.dumps({'users': [{
            'email': email_for(identity), 'account': {
                '_TypedMessage_': 'xray.proxy.vless.Account', 'id': identity,
            },
        }]})

        with tempfile.TemporaryDirectory() as directory:
            saved = Path(directory) / 'endpoint.json'
            original = json.dumps(endpoint)
            replacement = json.dumps(dict(endpoint, host='1.1.1.1'))
            saved.write_text(original, encoding='utf-8')

            def replace_during_read(*args):
                pending = saved.with_suffix('.tmp')
                pending.write_text(replacement, encoding='utf-8')
                pending.replace(saved)
                return runtime

            args = ['--host', endpoint['host'], '--output', str(saved), '--check-health']
            output = io.StringIO()
            with (
                patch.object(configure_endpoint.os, 'geteuid', return_value=0),
                patch.object(configure_endpoint.subprocess, 'run', return_value=SimpleNamespace(stdout='{}')),
                patch.object(configure_endpoint, 'public_endpoint', return_value=endpoint),
                patch.object(configure_endpoint, 'read_member_rows', return_value=[(200, identity)]),
                patch.object(configure_endpoint.time, 'time', return_value=100),
                patch.object(configure_endpoint.Xray, 'api', side_effect=replace_during_read) as api,
                contextlib.redirect_stdout(output),
            ):
                self.assertEqual(configure_endpoint.main(args), 3)
                self.assertIn('RESULT=MISMATCH', output.getvalue())
                self.assertIn('HOST_MATCHES=false', output.getvalue())
                self.assertEqual(saved.read_text(encoding='utf-8'), replacement)

                output.seek(0)
                output.truncate(0)
                api.side_effect = None
                api.return_value = runtime
                saved.write_text(original, encoding='utf-8')
                self.assertEqual(configure_endpoint.main(args), 0)
                self.assertIn('RESULT=PARAMETERS_MATCH', output.getvalue())
                self.assertEqual(saved.read_text(encoding='utf-8'), original)

    def test_check_health_observes_new_subscription_during_xray_read(self):
        endpoint = {
            'host': '8.8.8.8', 'port': 443, 'network': 'tcp',
            'security': 'reality', 'sni': 'example.invalid',
            'public_key': 'A' * 43, 'short_id': '', 'flow': '',
        }
        identity = 'fd78901e-fc9c-4c9d-a6f4-2a83a434590b'
        rows = []

        def read_runtime(*args):
            # The runtime snapshot still lacks the newly activated account.
            rows.append((200, identity))
            return '{"users":[]}'

        with tempfile.TemporaryDirectory() as directory:
            saved = Path(directory) / 'endpoint.json'
            original = json.dumps(endpoint)
            saved.write_text(original, encoding='utf-8')
            output = io.StringIO()
            args = ['--host', endpoint['host'], '--output', str(saved), '--check-health']
            with patch.object(configure_endpoint.os, 'geteuid', return_value=0), \
                 patch.object(configure_endpoint.subprocess, 'run', return_value=SimpleNamespace(stdout='{}')), \
                 patch.object(configure_endpoint, 'public_endpoint', return_value=endpoint), \
                 patch.object(configure_endpoint, 'read_member_rows', side_effect=lambda _: list(rows)), \
                 patch.object(configure_endpoint.time, 'time', return_value=100), \
                 patch.object(configure_endpoint.Xray, 'api', side_effect=read_runtime) as api, \
                 contextlib.redirect_stdout(output):
                self.assertEqual(configure_endpoint.main(args), 3)
                self.assertIn('RESULT=MISMATCH', output.getvalue())
                self.assertIn('MISSING=1', output.getvalue())

                output.seek(0)
                output.truncate(0)
                api.side_effect = None
                api.return_value = json.dumps({'users': [{
                    'email': email_for(identity), 'account': {
                        '_TypedMessage_': 'xray.proxy.vless.Account', 'id': identity,
                    },
                }]})
                self.assertEqual(configure_endpoint.main(args), 0)
                self.assertIn('RESULT=PARAMETERS_MATCH', output.getvalue())
                self.assertNotIn(identity, output.getvalue())
            self.assertEqual(original, saved.read_text(encoding='utf-8'))


if __name__ == '__main__':
    unittest.main()
