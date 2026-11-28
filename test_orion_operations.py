import json
import tempfile
import unittest
from pathlib import Path

from test_orion_cli import orion_run


class OrionOperations(unittest.TestCase):
    def test_shield_exact_version_and_ecosystem(orion_case):
        with tempfile.TemporaryDirectory() as orion_tmp:
            orion_root = Path(orion_tmp)
            orion_packages = orion_root / 'packages.json'
            orion_advisories = orion_root / 'advisories.json'
            orion_packages.write_text(json.dumps([{'ecosystem':'pypi','name':'demo','version':'1'},
                                                   {'ecosystem':'npm','name':'demo','version':'1'}]), encoding='utf-8')
            orion_advisories.write_text(json.dumps([{'id':'DEMO-1','ecosystem':'pypi','name':'demo','versions':['1']}]), encoding='utf-8')
            orion_result = orion_run('shield', str(orion_packages), str(orion_advisories))
            orion_case.assertEqual(orion_result.returncode, 0, orion_result.stderr)
            orion_case.assertEqual(json.loads(orion_result.stdout)['matches'],
                [{'id':'DEMO-1','ecosystem':'pypi','name':'demo','version':'1'}])

    def test_logger_utc_order_and_bad_line(orion_case):
        with tempfile.TemporaryDirectory() as orion_tmp:
            orion_file = Path(orion_tmp) / 'events.jsonl'
            orion_file.write_text('{"timestamp":"2025-01-01T04:00:00+00:00","event":"later"}\n'
                                  '{"timestamp":"2025-01-01T04:20:00+01:00","event":"earlier"}\n'
                                  '{"timestamp":"2025-01-01T04:00:00","event":"no offset"}\n', encoding='utf-8')
            orion_result = orion_run('logger', str(orion_file), '--detail')
            orion_case.assertEqual(orion_result.returncode, 0, orion_result.stderr)
            orion_data = json.loads(orion_result.stdout)
            orion_case.assertEqual([orion_row['event'] for orion_row in orion_data['timeline']], ['earlier','later'])
            orion_case.assertEqual(orion_data['detail']['rejected_lines'], [3])

    def test_visualizer_declared_links_only(orion_case):
        with tempfile.TemporaryDirectory() as orion_tmp:
            orion_file = Path(orion_tmp) / 'map.json'
            orion_file.write_text('{"edge":{"links":["db","missing","db"]},"db":{}}', encoding='utf-8')
            orion_result = orion_run('visualizer', str(orion_file), '--detail')
            orion_case.assertEqual(orion_result.returncode, 0, orion_result.stderr)
            orion_data = json.loads(orion_result.stdout)
            orion_case.assertEqual(orion_data['edges'], [['edge','db']])
            orion_case.assertEqual(orion_data['detail']['unresolved_links'], [['edge','missing']])
            orion_case.assertIn('n1 -> n0;', orion_data['detail']['dot'])
