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


def orion_hash(orion_file, orion_expected=None):
    if orion_expected is not None and not re.fullmatch('[0-9a-fA-F]{64}', orion_expected):
        raise ValueError('Expected a 64-character SHA-256 digest')
    orion_digest = hashlib.sha256()
    with _orion_path(orion_file).open('rb', buffering=0) as orion_stream:
        with memoryview(bytearray(1024 * 1024)) as orion_buffer:
            while orion_size := orion_stream.readinto(orion_buffer):
                orion_digest.update(orion_buffer[:orion_size])
    orion_hex = orion_digest.hexdigest()
    orion_matches = None if orion_expected is None else hmac.compare_digest(orion_hex, orion_expected.lower())
    return {'sha256': orion_hex, 'matches': orion_matches}, int(orion_matches is False)


def orion_cidr(orion_network, orion_address=None):
    orion_subnet = ipaddress.ip_network(orion_network, strict=False)
    return {'network': str(orion_subnet), 'version': orion_subnet.version,
            'addresses': orion_subnet.num_addresses, 'first': str(orion_subnet.network_address),
            'last': str(orion_subnet.broadcast_address),
            'contains': None if orion_address is None else ipaddress.ip_address(orion_address) in orion_subnet}, 0


def orion_headers(orion_file):
    orion_observed = set()
    for orion_index, orion_line in enumerate(_orion_read(orion_file).splitlines()):
        if orion_index == 0 and orion_line.startswith('HTTP/'):
            continue
        if not orion_line.strip():
            break
        orion_name, orion_separator, orion_value = orion_line.partition(':')
        if orion_separator and orion_value.strip():
            orion_observed.add(orion_name.strip().lower())
    return {'observed': sorted(orion_observed & _ORION_HEADERS.keys()),
            'review': {orion_name: orion_note for orion_name, orion_note in _ORION_HEADERS.items()
                       if orion_name not in orion_observed}}, 0


def orion_sentinel(orion_file):
    orion_counts = Counter()
    orion_invalid = 0
    with _orion_path(orion_file).open('rb') as orion_stream:
        while orion_line := orion_stream.readline(_ORION_LINE + 1):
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
                continue
            orion_level = orion_event.get('level')
            orion_level = orion_level.strip().lower() if isinstance(orion_level, str) else 'unknown'
            orion_counts[orion_level if orion_level in _ORION_LEVELS else 'unknown'] += 1
    return {'by_level': dict(orion_counts), 'invalid_lines': orion_invalid, 'records': sum(orion_counts.values())}, 0


def orion_report(orion_file):
    orion_findings = json.loads(_orion_read(orion_file))
    if not isinstance(orion_findings, list) or any(not isinstance(orion_item, dict) for orion_item in orion_findings):
        raise ValueError('Expected a JSON array of finding objects')
    orion_counts = Counter()
    for orion_item in orion_findings:
        orion_level = orion_item.get('severity')
        orion_level = orion_level.strip().lower() if isinstance(orion_level, str) else 'unknown'
        orion_counts[orion_level if orion_level in _ORION_SEVERITIES else 'unknown'] += 1
    return {'total': len(orion_findings), 'by_severity': dict(orion_counts)}, 0


def orion_inventory(orion_before, orion_after):
    orion_old = json.loads(_orion_read(orion_before))
    orion_new = json.loads(_orion_read(orion_after))
    if any(not isinstance(orion_export, dict) or any(not isinstance(orion_item, dict) for orion_item in orion_export.values())
           for orion_export in (orion_old, orion_new)):
        raise ValueError('Expected JSON objects mapping asset IDs to asset objects')
    return {'added': sorted(orion_new.keys() - orion_old.keys()),
            'removed': sorted(orion_old.keys() - orion_new.keys()),
            'changed': sorted(orion_key for orion_key in orion_old.keys() & orion_new.keys()
                              if orion_old[orion_key] != orion_new[orion_key])}, 0
