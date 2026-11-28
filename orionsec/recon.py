"""Reconcile two local enterprise asset exports without contacting any assets."""
import ipaddress
import json
from collections import defaultdict

from .offline import _orion_read


def _orion_unique(orion_pairs):
    orion_object = {}
    for orion_key, orion_value in orion_pairs:
        if orion_key in orion_object:
            raise ValueError('duplicate JSON key in inventory')
        orion_object[orion_key] = orion_value
    return orion_object


def _orion_load(orion_path):
    orion_assets = json.loads(_orion_read(orion_path), object_pairs_hook=_orion_unique)
    if not isinstance(orion_assets, dict) or any(
        not orion_id.strip() or not isinstance(orion_asset, dict)
        for orion_id, orion_asset in orion_assets.items()
    ):
        raise ValueError('Expected a JSON object mapping nonempty asset IDs to objects')
    return orion_assets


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
