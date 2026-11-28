"""Offline detail-mode and backwards-compatibility checks."""
import json
import os
from pathlib import Path
import tempfile
import unittest

from test_orion_cli import orion_run


class OrionDetail(unittest.TestCase):
    def test_all_portable_tools(orion_case):
        with tempfile.TemporaryDirectory() as orion_tmp:
            orion_path = Path(orion_tmp) / 'input'
            orion_next = Path(orion_tmp) / 'next'

            def orion_detail(*orion_args):
                orion_result = orion_run(*orion_args, '--detail')
                orion_case.assertEqual(orion_result.returncode, 0, orion_result.stderr)
                return json.loads(orion_result.stdout)['detail']

            orion_path.write_bytes(b'abc')
            orion_case.assertEqual(orion_detail('hash', str(orion_path))['bytes'], 3)
            orion_case.assertEqual(set(json.loads(orion_run('hash', str(orion_path)).stdout)), {'matches', 'sha256'})
            orion_case.assertEqual(orion_detail('cidr', '192.0.2.1/31')['usable_addresses'], 2)
            orion_case.assertEqual(orion_detail('cidr', '2001:db8::1/128')['usable_addresses'], 1)
            orion_path.write_text('HTTP/1.1 200 OK\nX-Content-Type-Options: wrong\nSet-Cookie: sid=synthetic; HttpOnly\n\n', encoding='utf-8')
            orion_result = orion_detail('headers', str(orion_path))
            orion_case.assertEqual(orion_result['checks']['x-content-type-options'], 'review_value')
            orion_case.assertNotIn('synthetic', json.dumps(orion_result))
            orion_path.write_bytes(b'{"level":"warn"}\nnot json\n{"level":"fatal"}\n')
            orion_result = orion_detail('sentinel', str(orion_path))
            orion_case.assertEqual(orion_result['invalid_line_samples'], [2])
            orion_case.assertEqual(orion_result['normalized_levels'], {'critical': 1, 'warning': 1})
            orion_path.write_text('[{"severity":"high","status":"open"},{"severity":"critical","status":"resolved"}]', encoding='utf-8')
            orion_case.assertEqual(orion_detail('report', str(orion_path))['open_high_or_critical'], 1)
            orion_path.write_text('{"a":{"zone":"east"}}', encoding='utf-8')
            orion_next.write_text('{"a":{"zone":"west"}}', encoding='utf-8')
            orion_case.assertEqual(orion_detail('inventory', str(orion_path), str(orion_next))['changed_fields'], {'a': ['zone']})

    @unittest.skipUnless(hasattr(os, 'O_NOFOLLOW') and os.open in os.supports_dir_fd, 'POSIX evidence only')
    def test_evidence_detail_exit_and_counts(orion_case):
        with tempfile.TemporaryDirectory() as orion_tmp:
            orion_root = Path(orion_tmp)
            (orion_root / 'audit.log').write_text('fixture', encoding='utf-8')
            orion_manifest = str(orion_root / 'manifest.json')
            orion_case.assertEqual(orion_run('evidence', 'create', orion_tmp, orion_manifest, 'audit.log').returncode, 0)
            (orion_root / 'audit.log').unlink()
            orion_result = orion_run('evidence', 'verify', orion_tmp, orion_manifest, '--detail')
            orion_case.assertEqual(orion_result.returncode, 1, orion_result.stderr)
            orion_case.assertEqual(json.loads(orion_result.stdout)['counts'], {'missing': 1})
