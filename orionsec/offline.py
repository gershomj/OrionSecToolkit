"""Deterministic analysis of operator-supplied exports; no network access."""
import hashlib
import hmac
import ipaddress
import json
import re
import stat

from collections import Counter
from pathlib import Path

_ORION_LIMIT = 16 * 1024 * 1024
_ORION_LINE = 1024 * 1024
_ORION_HEADERS = {
    'strict-transport-security': 'Check applicability on HTTPS responses.',
    'content-security-policy': 'Review a CSP appropriate to the application.',
    'x-content-type-options': 'Check whether nosniff is set.',
    'referrer-policy': 'Choose a referrer policy for the site.',
    'permissions-policy': 'Review browser feature permissions.',
}
_ORION_LEVELS = frozenset(('trace', 'debug', 'info', 'notice', 'warning', 'error', 'critical', 'alert', 'emergency'))
_ORION_SEVERITIES = frozenset(('info', 'low', 'medium', 'high', 'critical'))
_ORION_ALIASES = {'warn': 'warning', 'fatal': 'critical', 'err': 'error'}
_ORION_STATES = frozenset(('open', 'in_progress', 'resolved', 'accepted'))


def _orion_path(orion_path):
    orion_path = Path(orion_path)
    if not stat.S_ISREG(orion_path.stat().st_mode):
        raise ValueError('Input must be a regular file')
    return orion_path


def _orion_read(orion_path):
    with _orion_path(orion_path).open('rb') as orion_stream:
        orion_data = orion_stream.read(_ORION_LIMIT + 1)
    if len(orion_data) > _ORION_LIMIT:
        raise ValueError('Input exceeds the 16 MiB limit')
    return orion_data.decode('utf-8-sig')


def orion_hash(orion_file, orion_expected=None, *, orion_detail=False):
    if orion_expected is not None and not re.fullmatch('[0-9a-fA-F]{64}', orion_expected):
        raise ValueError('Expected a 64-character SHA-256 digest')
    orion_digest = hashlib.sha256()
    orion_total = 0
    with _orion_path(orion_file).open('rb', buffering=0) as orion_stream:
        with memoryview(bytearray(1024 * 1024)) as orion_buffer:
            while orion_size := orion_stream.readinto(orion_buffer):
                orion_digest.update(orion_buffer if orion_size == len(orion_buffer) else orion_buffer[:orion_size])
                orion_total += orion_size
    orion_hex = orion_digest.hexdigest()
    orion_matches = None if orion_expected is None else hmac.compare_digest(orion_hex, orion_expected.lower())
    orion_result = {'sha256': orion_hex, 'matches': orion_matches}
    if orion_detail:
        orion_result['detail'] = {'algorithm': 'sha256', 'bytes': orion_total}
    return orion_result, int(orion_matches is False)


def orion_cidr(orion_network, orion_address=None, *, orion_detail=False):
    orion_subnet = ipaddress.ip_network(orion_network, strict=False)
    orion_result = {'network': str(orion_subnet), 'version': orion_subnet.version,
            'addresses': orion_subnet.num_addresses, 'first': str(orion_subnet.network_address),
            'last': str(orion_subnet.broadcast_address),
            'contains': None if orion_address is None else ipaddress.ip_address(orion_address) in orion_subnet}
    if orion_detail:
        orion_skip_first = int(orion_subnet.num_addresses > 2)
        orion_skip_last = int(orion_skip_first and orion_subnet.version == 4)
        orion_result['detail'] = {'prefix_length': orion_subnet.prefixlen, 'netmask': str(orion_subnet.netmask),
                                  'first_usable': str(orion_subnet.network_address + orion_skip_first),
                                  'last_usable': str(orion_subnet.broadcast_address - orion_skip_last),
                                  'usable_addresses': orion_subnet.num_addresses - orion_skip_first - orion_skip_last}
    return orion_result, 0


def orion_headers(orion_file, *, orion_detail=False):
    orion_observed = Counter()
    orion_nosniff = True
    orion_cookies = Counter()
    for orion_index, orion_line in enumerate(_orion_read(orion_file).splitlines()):
        if orion_index == 0 and orion_line.startswith('HTTP/'):
            continue
        if not orion_line.strip():
            break
        orion_name, orion_separator, orion_value = orion_line.partition(':')
        if orion_separator and orion_value.strip():
            orion_name = orion_name.strip().lower()
            if orion_name in _ORION_HEADERS:
                orion_observed[orion_name] += 1
                if orion_detail and orion_name == 'x-content-type-options':
                    orion_nosniff &= orion_value.strip().lower() == 'nosniff'
            if orion_detail and orion_name == 'set-cookie':
                orion_attributes = {orion_part.split('=', 1)[0].strip().lower()
                                    for orion_part in orion_value.split(';')[1:]}
                orion_cookies['cookies'] += 1
                for orion_flag in ('secure', 'httponly', 'samesite'):
                    orion_cookies[f'without_{orion_flag}'] += orion_flag not in orion_attributes
    orion_result = {'observed': sorted(orion_observed),
            'review': {orion_name: orion_note for orion_name, orion_note in _ORION_HEADERS.items()
                       if orion_name not in orion_observed}}
    if orion_detail:
        orion_checks = {orion_name: 'present_not_validated' if orion_name in orion_observed else 'missing'
                        for orion_name in _ORION_HEADERS}
        if 'x-content-type-options' in orion_observed:
            orion_checks['x-content-type-options'] = 'nosniff' if orion_nosniff else 'review_value'
        orion_result['detail'] = {'checks': orion_checks, 'header_counts': dict(orion_observed),
                                  'cookie_flags': dict(orion_cookies)}
    return orion_result, 0


def orion_sentinel(orion_file, *, orion_detail=False):
    orion_counts = Counter()
    orion_invalid = 0
    orion_samples = []
    orion_lines = 0
    with _orion_path(orion_file).open('rb') as orion_stream:
        while orion_line := orion_stream.readline(_ORION_LINE + 1):
            orion_lines += 1
            if len(orion_line) > _ORION_LINE:
                raise ValueError('A log line exceeds the 1 MiB limit')
            if not orion_line.strip():
                continue
            try:
                orion_event = json.loads(orion_line)
                if not isinstance(orion_event, dict):
                    raise ValueError('Expected a log object')
            except (ValueError, RecursionError):
                orion_invalid += 1
                if orion_detail and len(orion_samples) < 20:
                    orion_samples.append(orion_lines)
                continue
            orion_level = orion_event.get('level')
            orion_level = orion_level.strip().lower() if isinstance(orion_level, str) else 'unknown'
            orion_counts[orion_level if orion_level in _ORION_LEVELS or (orion_detail and orion_level in _ORION_ALIASES) else 'unknown'] += 1
    orion_total = sum(orion_counts.values())
    orion_result = {'by_level': dict(orion_counts), 'invalid_lines': orion_invalid, 'records': orion_total}
    if orion_detail:
        orion_normalized = Counter()
        for orion_level, orion_count in orion_counts.items():
            orion_normalized[_ORION_ALIASES.get(orion_level, orion_level)] += orion_count
            if orion_level in _ORION_ALIASES:
                del orion_result['by_level'][orion_level]
                orion_result['by_level']['unknown'] = orion_result['by_level'].get('unknown', 0) + orion_count
        orion_result['detail'] = {'lines': orion_lines, 'invalid_line_samples': orion_samples,
                                  'normalized_levels': dict(orion_normalized)}
    return orion_result, 0


def orion_report(orion_file, *, orion_detail=False):
    orion_findings = json.loads(_orion_read(orion_file))
    if not isinstance(orion_findings, list):
        raise ValueError('Expected a JSON array of finding objects')
    orion_counts = Counter()
    orion_statuses = Counter()
    orion_urgent = 0
    for orion_item in orion_findings:
        if not isinstance(orion_item, dict):
            raise ValueError('Expected a JSON array of finding objects')
        orion_level = orion_item.get('severity')
        orion_level = orion_level.strip().lower() if isinstance(orion_level, str) else 'unknown'
        orion_counts[orion_level if orion_level in _ORION_SEVERITIES else 'unknown'] += 1
        if orion_detail:
            orion_status = orion_item.get('status')
            orion_status = orion_status.strip().lower() if isinstance(orion_status, str) else 'unknown'
            orion_statuses[orion_status if orion_status in _ORION_STATES else 'unknown'] += 1
            orion_urgent += orion_status in ('open', 'in_progress') and orion_level in ('high', 'critical')
    orion_result = {'total': len(orion_findings), 'by_severity': dict(orion_counts)}
    if orion_detail:
        orion_result['detail'] = {'by_status': dict(orion_statuses), 'open_high_or_critical': orion_urgent}
    return orion_result, 0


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
