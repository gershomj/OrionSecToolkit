import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class EvidenceTests(unittest.TestCase):
    def test_create_verify_and_detect_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log = root / 'audit.log'
            log.write_bytes(b'abc')
            manifest = root / 'manifest.json'
            def run(*args):
                return subprocess.run([sys.executable, '-m', 'tools.evidence.cli', *args],
                                      capture_output=True, text=True)
            created = run('create', str(root), str(manifest), 'audit.log')
            self.assertEqual(created.returncode, 0, created.stderr)
            data = json.loads(manifest.read_text())
            self.assertEqual(data['files'][0]['sha256'],
                             'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
            self.assertEqual(run('verify', str(root), str(manifest)).returncode, 0)
            log.write_bytes(b'abd')
            self.assertEqual(run('verify', str(root), str(manifest)).returncode, 1)
            self.assertEqual(run('create', str(root), str(manifest), 'audit.log').returncode, 2)
            self.assertEqual(json.loads(manifest.read_text()), data)
            data['files'][0]['name'] = '../outside'
            manifest.write_text(json.dumps(data))
            self.assertEqual(run('verify', str(root), str(manifest)).returncode, 2)


if __name__ == '__main__':
    unittest.main()
