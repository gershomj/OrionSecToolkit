import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class EvidenceTests(unittest.TestCase):
    @staticmethod
    def orion_run(*orion_args):
        return subprocess.run([sys.executable, '-m', 'tools.evidence.cli', *orion_args],
                              capture_output=True, text=True)

    def test_create_verify_and_detect_changes(orion_case):
        with tempfile.TemporaryDirectory() as orion_tmp:
            orion_root = Path(orion_tmp)
            orion_log = orion_root / 'audit.log'
            orion_log.write_bytes(b'abc')
            orion_manifest = orion_root / 'manifest.json'
            orion_create = ('create', orion_tmp, str(orion_manifest), 'audit.log')
            orion_verify = ('verify', orion_tmp, str(orion_manifest))
            orion_created = orion_case.orion_run(*orion_create)
            orion_case.assertEqual(orion_created.returncode, 0, orion_created.stderr)
            orion_data = json.loads(orion_manifest.read_text())
            orion_case.assertEqual(orion_data['files'][0]['sha256'], hashlib.sha256(b'abc').hexdigest())
            orion_case.assertEqual(orion_case.orion_run(*orion_verify).returncode, 0)
            orion_log.write_bytes(b'abd')
            orion_case.assertEqual(orion_case.orion_run(*orion_verify).returncode, 1)
            orion_case.assertEqual(orion_case.orion_run(*orion_create).returncode, 2)
            orion_case.assertEqual(json.loads(orion_manifest.read_text()), orion_data)
            orion_data['files'][0]['name'] = '../outside'
            orion_manifest.write_text(json.dumps(orion_data))
            orion_case.assertEqual(orion_case.orion_run(*orion_verify).returncode, 2)

    def test_verify_v1_manifest_with_empty_and_multiblock_files(orion_case):
        with tempfile.TemporaryDirectory() as orion_tmp:
            orion_root = Path(orion_tmp)
            orion_artifacts = {'empty.log': b'', 'large.log': b'abc' * 700001}
            orion_entries = []
            for orion_name, orion_bytes in orion_artifacts.items():
                (orion_root / orion_name).write_bytes(orion_bytes)
                orion_entries.append({'name': orion_name, 'size': len(orion_bytes),
                                      'sha256': hashlib.sha256(orion_bytes).hexdigest()})
            orion_path = orion_root / 'legacy.json'
            orion_path.write_text(json.dumps({'version': 1, 'created_utc': '2026-01-01T00:00:00+00:00',
                                              'files': orion_entries}))
            orion_result = orion_case.orion_run('verify', orion_tmp, str(orion_path))
            orion_case.assertEqual(orion_result.returncode, 0, orion_result.stderr)
            orion_case.assertEqual(orion_result.stdout, "ok: 'empty.log'\nok: 'large.log'\n")
            (orion_root / 'empty.log').unlink()
            (orion_root / 'empty.log').symlink_to(orion_root / 'large.log')
            orion_result = orion_case.orion_run('verify', orion_tmp, str(orion_path))
            orion_case.assertEqual(orion_result.returncode, 1)
            orion_case.assertIn("unreadable or unsafe: 'empty.log'", orion_result.stdout)


if __name__ == '__main__':
    unittest.main()
