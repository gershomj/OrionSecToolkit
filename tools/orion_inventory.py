"""Compare two asset inventories."""
import json

# Direct script execution starts Python in tools/, not the checkout root.
if __package__ in (None, ''):
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from orionsec.command import run_tool
from orionsec.inputs import _orion_read


def orion_inventory(orion_before, orion_after, *, orion_detail=False):
    orion_old = json.loads(_orion_read(orion_before))
    orion_new = json.loads(_orion_read(orion_after))
    if any(not isinstance(orion_export, dict) or any(not isinstance(orion_item, dict) for orion_item in orion_export.values())
           for orion_export in (orion_old, orion_new)):
        raise ValueError('Expected JSON objects mapping asset IDs to asset objects')
    orion_result = {'added': sorted(orion_new.keys() - orion_old.keys()),
            'removed': sorted(orion_old.keys() - orion_new.keys()),
            'changed': sorted(orion_key for orion_key in orion_old.keys() & orion_new.keys()
                              if orion_old[orion_key] != orion_new[orion_key])}
    if orion_detail:
        orion_fields = {}
        orion_missing = object()
        for orion_asset in orion_result['changed']:
            orion_previous, orion_current = orion_old[orion_asset], orion_new[orion_asset]
            orion_fields[orion_asset] = sorted(orion_key for orion_key in orion_previous.keys() | orion_current.keys()
                                               if orion_previous.get(orion_key, orion_missing) != orion_current.get(orion_key, orion_missing))
        return {**orion_result, 'detail': {'before': len(orion_old), 'after': len(orion_new),
                                           'changed_fields': orion_fields}}, 0
    return orion_result, 0


ORION_SPEC = ('Compare two asset inventories', orion_inventory,
              (('before', 'Before export path', False), ('after', 'After export path', False)))


def main(orion_argv=None):
    return run_tool('orion_inventory.py', ORION_SPEC, orion_argv)


if __name__ == '__main__':
    raise SystemExit(main())
