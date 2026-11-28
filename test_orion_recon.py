import json
import tempfile
import unittest
from pathlib import Path

from test_orion_cli import orion_run


class OrionRecon(unittest.TestCase):
    def test_reconciles_inventory_without_echoing_values(orion_case):
        with tempfile.TemporaryDirectory() as orion_tmp:
            orion_approved = Path(orion_tmp) / 'approved.json'
            orion_observed = Path(orion_tmp) / 'observed.json'
            orion_approved.write_text(json.dumps({'edge': {'owner': 'team-a', 'approved': True},
                                                  'old': {'owner': 'team-b', 'approved': False}}), encoding='utf-8')
            orion_observed.write_text(json.dumps({'edge': {'ip': '2001:db8::1'},
                                                  'new': {'ip': '2001:0db8:0:0:0:0:0:1'},
                                                  'broken': {'ip': 'not-an-address'}}), encoding='utf-8')
            orion_result = orion_run('recon', str(orion_approved), str(orion_observed), '--detail')
            orion_case.assertEqual(orion_result.returncode, 0, orion_result.stderr)
            orion_data = json.loads(orion_result.stdout)
            orion_case.assertEqual(orion_data['unregistered'], ['broken', 'new'])
            orion_case.assertEqual(orion_data['not_observed'], ['old'])
            orion_case.assertEqual(orion_data['detail']['shared_address_groups'], [['edge', 'new']])
            orion_case.assertEqual(orion_data['detail']['invalid_addresses'], ['broken'])
            orion_case.assertNotIn('team-a', orion_result.stdout)
            orion_case.assertNotIn('2001:', orion_result.stdout)

    def test_duplicate_asset_id_rejected(orion_case):
        with tempfile.TemporaryDirectory() as orion_tmp:
            orion_path = Path(orion_tmp) / 'inventory.json'
            orion_path.write_text('{"same":{},"same":{}}', encoding='utf-8')
            orion_result = orion_run('recon', str(orion_path), str(orion_path))
            orion_case.assertEqual(orion_result.returncode, 2)
            orion_case.assertIn('duplicate JSON key', orion_result.stderr)
