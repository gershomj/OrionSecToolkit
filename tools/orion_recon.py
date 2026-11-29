"""Reconcile an asset register with a saved observation export."""
import ipaddress
from collections import defaultdict

# Direct script execution starts Python in tools/, not the checkout root.
if __package__ in (None, ''):
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from orionsec.command import run_tool
from orionsec.inputs import _orion_load


def orion_recon(orion_baseline, orion_observed, *, orion_detail=False):
    orion_registry = _orion_load(orion_baseline)
    orion_snapshot = _orion_load(orion_observed)
    orion_known = orion_registry.keys()
    orion_seen = orion_snapshot.keys()
    orion_result = {
        'counts': {'registered': len(orion_registry), 'observed': len(orion_snapshot),
                   'matched': len(orion_known & orion_seen)},
        'unregistered': sorted(orion_seen - orion_known),
        'not_observed': sorted(orion_known - orion_seen),
        'observed_not_approved': sorted(orion_id for orion_id in orion_known & orion_seen
                                        if orion_registry[orion_id].get('approved') is False),
    }
    if not orion_detail:
        return orion_result, 0

    orion_addresses = defaultdict(list)
    orion_invalid = []
    for orion_id, orion_asset in orion_snapshot.items():
        if 'ip' not in orion_asset:
            continue
        orion_ip = orion_asset['ip']
        try:
            if not isinstance(orion_ip, str) or '%' in orion_ip:
                raise ValueError('Expected an unscoped IP address string')
            orion_address = ipaddress.ip_address(orion_ip.strip())
        except ValueError:
            orion_invalid.append(orion_id)
        else:
            orion_addresses[orion_address].append(orion_id)

    orion_result['detail'] = {
        'missing_owner': sorted(orion_id for orion_id, orion_asset in orion_registry.items()
                                if not isinstance(orion_asset.get('owner'), str) or not orion_asset['owner'].strip()),
        'unknown_approval': sorted(orion_id for orion_id, orion_asset in orion_registry.items()
                                   if type(orion_asset.get('approved')) is not bool),
        'invalid_addresses': sorted(orion_invalid),
        'shared_address_groups': sorted(sorted(orion_group) for orion_group in orion_addresses.values()
                                        if len(orion_group) > 1),
    }
    return orion_result, 0


ORION_SPEC = ('Reconcile an asset register with a saved observation export', orion_recon,
              (('baseline', 'Asset register path', False),
               ('observed', 'Observation export path', False)))


def main(orion_argv=None):
    return run_tool('orion_recon.py', ORION_SPEC, orion_argv)


if __name__ == '__main__':
    raise SystemExit(main())
