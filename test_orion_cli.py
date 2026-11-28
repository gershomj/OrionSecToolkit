import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


def orion_run(*orion_args):
    return subprocess.run([sys.executable, '-m', 'orionsec', *orion_args],
                          capture_output=True, text=True, timeout=5)


class OrionCLI(unittest.TestCase):
    def test_hash_and_cidr(self):
        with tempfile.TemporaryDirectory() as orion_tmp:
            orion_file = Path(orion_tmp) / 'sample'
            orion_file.write_bytes(b'abc')
            orion_result = orion_run('hash', str(orion_file), '--expect', '0' * 64)
            self.assertEqual(orion_result.returncode, 1, orion_result.stderr)
            self.assertFalse(json.loads(orion_result.stdout)['matches'])
        self.assertTrue(json.loads(orion_run('cidr', '2001:db8::/64', '2001:db8::1').stdout)['contains'])

    def test_local_tools(self):
        with tempfile.TemporaryDirectory() as orion_tmp:
            orion_fixture = Path(orion_tmp) / 'input'
            orion_fixture.write_text('HTTP/1.1 200 OK\nX-Content-Type-Options: nosniff\n\nbody: ignored\n', encoding='utf-8')
            self.assertIn('x-content-type-options', json.loads(orion_run('headers', str(orion_fixture)).stdout)['observed'])
            orion_fixture.write_text('{"level":"ERROR"}\ninvalid\n', encoding='utf-8')
            self.assertEqual(json.loads(orion_run('sentinel', str(orion_fixture)).stdout)['by_level'], {'error': 1})
            self.assertEqual(orion_run('report', str(orion_fixture)).returncode, 2)
            orion_fixture.write_text('[{"severity":"low"},{"severity":"critical"}]', encoding='utf-8')
            self.assertEqual(json.loads(orion_run('report', str(orion_fixture)).stdout)['total'], 2)
            orion_new = Path(orion_tmp) / 'new'
            orion_fixture.write_text('{"asset-1":{"zone":"a"}}', encoding='utf-8')
            orion_new.write_text('{"asset-1":{"zone":"b"},"asset-2":{}}', encoding='utf-8')
            self.assertEqual(json.loads(orion_run('inventory', str(orion_fixture), str(orion_new)).stdout),
                             {'added': ['asset-2'], 'changed': ['asset-1'], 'removed': []})

    def test_interactive_selection(self):
        from orionsec import cli as orion_cli
        with patch('builtins.input', side_effect=['2', '2001:db8::/64', '2001:db8::1', '0']):
            self.assertEqual(orion_cli.main(['menu']), 0)

    def test_bad_input_exit(self):
        orion_result = orion_run('cidr', 'not-a-network')
        self.assertEqual(orion_result.returncode, 2)
        self.assertNotIn('Traceback', orion_result.stderr)
