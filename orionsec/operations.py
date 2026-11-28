"""Offline package review, incident timelines and declared topology."""
import json
from collections import defaultdict
from datetime import datetime, timezone

from .offline import _orion_read
from .recon import _orion_load, _orion_unique


def _orion_rows(orion_path):
    orion_data = json.loads(_orion_read(orion_path), object_pairs_hook=_orion_unique)
    if not isinstance(orion_data, list) or any(not isinstance(orion_row, dict) for orion_row in orion_data):
        raise ValueError('Expected a JSON array of objects')
    return orion_data


def _orion_string(orion_value):
    if not isinstance(orion_value, str) or not orion_value.strip():
        raise ValueError('Expected a nonempty string in a required field')
    return orion_value.strip()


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


def orion_logger(orion_file, *, orion_detail=False):
    orion_rows = []
    orion_rejected = 0
    orion_sample = []
    for orion_line, orion_text in enumerate(_orion_read(orion_file).split('\n'), 1):
        if not orion_text.strip():
            continue
        try:
            orion_event = json.loads(orion_text, object_pairs_hook=_orion_unique)
            if not isinstance(orion_event, dict):
                raise ValueError('Expected an event object')
            orion_stamp = datetime.fromisoformat(_orion_string(orion_event.get('timestamp')))
            if orion_stamp.tzinfo is None:
                raise ValueError('Expected a timezone offset')
            orion_stamp = orion_stamp.astimezone(timezone.utc)
            orion_label = _orion_string(orion_event.get('event'))
        except (ValueError, OverflowError, RecursionError):
            orion_rejected += 1
            if len(orion_sample) < 20:
                orion_sample.append(orion_line)
            continue
        orion_rows.append((orion_stamp, orion_line, orion_label))
    orion_rows.sort(key=lambda orion_row: orion_row[0])
    orion_result = {'timeline': [{'timestamp': orion_stamp.isoformat(), 'event': orion_label, 'line': orion_line}
                                 for orion_stamp, orion_line, orion_label in orion_rows], 'rejected': orion_rejected}
    if orion_detail:
        orion_result['detail'] = {'rejected_lines': orion_sample}
    return orion_result, 0


def _orion_dot_label(orion_name):
    # Quote data, not DOT syntax. Render control characters as spaces.
    orion_printable = ''.join(orion_char if orion_char.isprintable() else ' ' for orion_char in orion_name)
    return json.dumps(orion_printable, ensure_ascii=False)


def orion_visualizer(orion_file, *, orion_detail=False):
    orion_inventory = _orion_load(orion_file)
    orion_nodes = sorted(orion_inventory)
    orion_edges, orion_unresolved = set(), set()
    for orion_id, orion_asset in orion_inventory.items():
        orion_links = orion_asset.get('links', [])
        if not isinstance(orion_links, list):
            raise ValueError('Expected links to be an array of asset IDs')
        for orion_peer in orion_links:
            if not isinstance(orion_peer, str) or not orion_peer.strip():
                raise ValueError('Expected nonempty asset IDs in links')
            (orion_edges if orion_peer in orion_inventory else orion_unresolved).add((orion_id, orion_peer))
    orion_ordered = sorted(orion_edges)
    orion_result = {'nodes': orion_nodes, 'edges': orion_ordered, 'unresolved_count': len(orion_unresolved)}
    if orion_detail:
        orion_ids = {orion_id: f'n{orion_index}' for orion_index, orion_id in enumerate(orion_nodes)}
        orion_dot = ['digraph Orion {']
        orion_dot.extend(f'  {orion_ids[orion_id]} [label={_orion_dot_label(orion_id)}];' for orion_id in orion_nodes)
        orion_dot.extend(f'  {orion_ids[orion_source]} -> {orion_ids[orion_target]};'
                         for orion_source, orion_target in orion_ordered)
        orion_result['detail'] = {'unresolved_links': sorted(orion_unresolved), 'dot': '\n'.join([*orion_dot, '}'])}
    return orion_result, 0
