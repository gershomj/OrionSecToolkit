"""Match an installed-package export to supplied advisories."""
import json
from collections import defaultdict

# Direct script execution starts Python in tools/, not the checkout root.
if __package__ in (None, ''):
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from orionsec.command import run_tool
from orionsec.inputs import _orion_read, _orion_unique, _orion_string


def _orion_rows(orion_path):
    orion_data = json.loads(_orion_read(orion_path), object_pairs_hook=_orion_unique)
    if not isinstance(orion_data, list) or any(not isinstance(orion_row, dict) for orion_row in orion_data):
        raise ValueError('Expected a JSON array of objects')
    return orion_data


def _orion_package(orion_row):
    return (_orion_string(orion_row.get('ecosystem')).lower(), _orion_string(orion_row.get('name')))


def orion_shield(orion_packages, orion_advisories, *, orion_detail=False):
    orion_index = defaultdict(set)
    orion_rows = _orion_rows(orion_advisories)
    for orion_row in orion_rows:
        orion_package = _orion_package(orion_row)
        orion_id = _orion_string(orion_row.get('id'))
        orion_versions = orion_row.get('versions')
        if not isinstance(orion_versions, list) or not orion_versions:
            raise ValueError('Each advisory needs a nonempty versions array')
        for orion_version in orion_versions:
            orion_index[(*orion_package, _orion_string(orion_version))].add(orion_id)
    orion_installed = {(*_orion_package(orion_row), _orion_string(orion_row.get('version')))
                       for orion_row in _orion_rows(orion_packages)}
    orion_matches = [dict(ecosystem=orion_ecosystem, name=orion_name, version=orion_version, id=orion_id)
                     for orion_ecosystem, orion_name, orion_version in sorted(orion_installed)
                     for orion_id in sorted(orion_index.get((orion_ecosystem, orion_name, orion_version), ()))]
    orion_result = {'packages_checked': len(orion_installed), 'matches': orion_matches}
    if orion_detail:
        orion_result['detail'] = {'advisory_rows': len(orion_rows), 'indexed_versions': len(orion_index)}
    return orion_result, 0


ORION_SPEC = ('Match an installed-package export to supplied advisories', orion_shield,
              (('packages', 'Package export path', False),
               ('advisories', 'Advisory export path', False)))


def main(orion_argv=None):
    return run_tool('orion_shield.py', ORION_SPEC, orion_argv)


if __name__ == '__main__':
    raise SystemExit(main())
