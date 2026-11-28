"""Offline SHA-256 manifests for locally acquired audit artifacts."""

import hashlib
import os
import re
import stat
from datetime import datetime, timezone

_ORION_BLOCK_BYTES = 1024 * 1024
_ORION_SHA256 = re.compile('[0-9a-f]{64}')
_ORION_FORBIDDEN = re.compile(r'[/\\:\x00-\x1f\x7f]')


def validate_name(orion_name):
    if (not isinstance(orion_name, str) or not orion_name or orion_name in {'.', '..'}
            or _ORION_FORBIDDEN.search(orion_name)):
        raise ValueError('Expected a plain file name inside the evidence directory')
    return orion_name


def _orion_hash_stream(orion_stream, orion_expected_bytes):
    orion_digest = hashlib.sha256()
    orion_total = 0
    # Keep small files cheap while reusing storage for large artifacts.
    orion_capacity = min(_ORION_BLOCK_BYTES, max(8192, orion_expected_bytes))
    with memoryview(bytearray(orion_capacity)) as orion_buffer:
        while orion_read := orion_stream.readinto(orion_buffer):
            orion_digest.update(orion_buffer if orion_read == orion_capacity else orion_buffer[:orion_read])
            orion_total += orion_read
    return orion_total, orion_digest.hexdigest()


def fingerprint(orion_root_fd, orion_name):
    orion_fd = os.open(validate_name(orion_name), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                       dir_fd=orion_root_fd)
    with os.fdopen(orion_fd, 'rb', buffering=0) as orion_stream:
        orion_before = os.fstat(orion_fd)
        if not stat.S_ISREG(orion_before.st_mode):
            raise ValueError(f'Not a regular file: {orion_name!r}')
        orion_size, orion_digest = _orion_hash_stream(orion_stream, orion_before.st_size)
        orion_after = os.fstat(orion_fd)
        if (orion_size != orion_before.st_size
                or orion_before.st_mtime_ns != orion_after.st_mtime_ns
                or orion_before.st_ctime_ns != orion_after.st_ctime_ns):
            raise OSError(f'File changed during hashing: {orion_name!r}')
    return {'name': orion_name, 'size': orion_size, 'sha256': orion_digest}


def create(orion_root_fd, orion_names):
    orion_catalog = sorted({validate_name(orion_name) for orion_name in orion_names})
    if not orion_catalog:
        raise ValueError('At least one file is required')
    return {'version': 1, 'created_utc': datetime.now(timezone.utc).isoformat(),
            'files': [fingerprint(orion_root_fd, orion_name) for orion_name in orion_catalog]}


def _orion_validate_catalog(orion_manifest):
    if not isinstance(orion_manifest, dict) or orion_manifest.get('version') != 1:
        raise ValueError('Expected a version 1 evidence manifest')
    orion_catalog = orion_manifest.get('files')
    if not isinstance(orion_catalog, list) or not orion_catalog:
        raise ValueError('Expected a nonempty file list')
    orion_seen = set()
    for orion_entry in orion_catalog:
        if not isinstance(orion_entry, dict):
            raise ValueError('Invalid file entry')
        orion_name = validate_name(orion_entry.get('name'))
        orion_size, orion_digest = orion_entry.get('size'), orion_entry.get('sha256')
        if (orion_name in orion_seen or type(orion_size) is not int or orion_size < 0
                or not isinstance(orion_digest, str) or not _ORION_SHA256.fullmatch(orion_digest)):
            raise ValueError('Invalid or duplicate file entry')
        orion_seen.add(orion_name)
    return orion_catalog


def _orion_check_entry(orion_root_fd, orion_entry):
    orion_name = orion_entry['name']
    try:
        orion_actual = fingerprint(orion_root_fd, orion_name)
    except FileNotFoundError:
        return orion_name, 'missing'
    except (ValueError, OSError):
        return orion_name, 'unreadable or unsafe'
    orion_matches = (orion_actual['size'] == orion_entry['size']
                     and orion_actual['sha256'] == orion_entry['sha256'])
    return orion_name, 'ok' if orion_matches else 'changed'


def verify(orion_root_fd, orion_manifest):
    # Reject malformed manifests in full before reading any artifact.
    orion_catalog = _orion_validate_catalog(orion_manifest)
    return [_orion_check_entry(orion_root_fd, orion_entry) for orion_entry in orion_catalog]
