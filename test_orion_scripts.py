import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

_ORION_ROOT = Path(__file__).resolve().parent


class OrionScripts(unittest.TestCase):
    def test_all_scripts_match_router_from_outside_checkout(orion_case):
        with tempfile.TemporaryDirectory() as orion_tmp:
            orion_root = Path(orion_tmp)
            orion_fixtures = {
                'asset.json': '{"edge": {"links": []}}', 'headers.txt': 'X-Content-Type-Options: nosniff\n',
                'events.jsonl': '{"level":"warn","event":"review","timestamp":"2025-01-01T00:00:00Z"}\n',
                'rows.json': '[]',
            }
            for orion_name, orion_content in orion_fixtures.items():
                (orion_root / orion_name).write_text(orion_content, encoding='utf-8')
            orion_commands = {
                'hash': ['asset.json', '--expect', '0' * 64], 'cidr': ['192.0.2.0/24'],
                'headers': ['headers.txt'], 'sentinel': ['events.jsonl'], 'report': ['rows.json'],
                'inventory': ['asset.json', 'asset.json'], 'recon': ['asset.json', 'asset.json'],
                'shield': ['rows.json', 'rows.json'], 'logger': ['events.jsonl'], 'visualizer': ['asset.json'],
            }
            for orion_name, orion_args in orion_commands.items():
                with orion_case.subTest(tool=orion_name):
                    orion_direct = orion_case.run_cli(orion_tmp, f'tools/orion_{orion_name}.py', *orion_args, '--detail')
                    orion_routed = orion_case.run_cli(orion_tmp, 'main.py', orion_name, *orion_args, '--detail')
                    orion_case.assertEqual(orion_direct.returncode, int(orion_name == 'hash'), orion_direct.stderr)
                    orion_case.assertEqual((orion_direct.returncode, orion_direct.stdout, orion_direct.stderr),
                                           (orion_routed.returncode, orion_routed.stdout, orion_routed.stderr))

    @unittest.skipUnless(hasattr(os, 'O_NOFOLLOW') and os.open in os.supports_dir_fd, 'POSIX evidence only')
    def test_evidence_script_and_router_interoperate(orion_case):
        with tempfile.TemporaryDirectory() as orion_tmp:
            (Path(orion_tmp) / 'log').write_bytes(b'log')
            orion_create = orion_case.run_cli(orion_tmp, 'tools/orion_evidence.py', 'create', '.', 'baseline.json', 'log')
            orion_case.assertEqual(orion_create.returncode, 0, orion_create.stderr)
            orion_verify = orion_case.run_cli(orion_tmp, 'main.py', 'evidence', 'verify', '.', 'baseline.json')
            orion_case.assertEqual(orion_verify.returncode, 0, orion_verify.stderr)
            orion_case.assertEqual(orion_verify.stdout, "ok: 'log'\n")

    @staticmethod
    def run_cli(orion_cwd, orion_script, *orion_args):
        return subprocess.run([sys.executable, str(_ORION_ROOT / orion_script), *orion_args],
                              cwd=orion_cwd, capture_output=True, text=True, timeout=5)
