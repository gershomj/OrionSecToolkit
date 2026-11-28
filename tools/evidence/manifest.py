"""Offline SHA-256 manifests for locally acquired audit artifacts."""

import hashlib
import os
import re
import stat
from datetime import datetime, timezone


def validate_name(name):
    if (not isinstance(name, str) or not name or name in {'.', '..'}
            or any(c in name for c in '/\\:')
            or any(ord(c) < 32 or ord(c) == 127 for c in name)):
        raise ValueError('Expected a plain file name inside the evidence directory')
    return name


def fingerprint(root_fd, name):
    fd = os.open(validate_name(name), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                 dir_fd=root_fd)
    with os.fdopen(fd, 'rb') as artifact:
        before = os.fstat(artifact.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise ValueError(f'Not a regular file: {name!r}')
        digest = hashlib.sha256()
        size = 0
        for block in iter(lambda: artifact.read(1024 * 1024), b''):
            digest.update(block)
            size += len(block)
        after = os.fstat(artifact.fileno())
        if (size != before.st_size or before.st_mtime_ns != after.st_mtime_ns
                or before.st_ctime_ns != after.st_ctime_ns):
            raise OSError(f'File changed during hashing: {name!r}')
    return {'name': name, 'size': size, 'sha256': digest.hexdigest()}


def create(root_fd, names):
    names = sorted({validate_name(name) for name in names})
    if not names:
        raise ValueError('At least one file is required')
    return {'version': 1, 'created_utc': datetime.now(timezone.utc).isoformat(),
            'files': [fingerprint(root_fd, name) for name in names]}


def verify(root_fd, manifest):
    if not isinstance(manifest, dict) or manifest.get('version') != 1:
        raise ValueError('Expected a version 1 evidence manifest')
    files = manifest.get('files')
    if not isinstance(files, list) or not files:
        raise ValueError('Expected a nonempty file list')
    seen = set()
    for entry in files:
        if not isinstance(entry, dict):
            raise ValueError('Invalid file entry')
        name = validate_name(entry.get('name'))
        size, digest = entry.get('size'), entry.get('sha256')
        if (name in seen or type(size) is not int or size < 0
                or not isinstance(digest, str) or not re.fullmatch('[0-9a-f]{64}', digest)):
            raise ValueError('Invalid or duplicate file entry')
        seen.add(name)
    results = []
    for entry in files:
        name = entry['name']
        try:
            actual = fingerprint(root_fd, name)
        except FileNotFoundError:
            results.append((name, 'missing'))
        except (ValueError, OSError):
            results.append((name, 'unreadable or unsafe'))
        else:
            matches = actual['size'] == entry['size'] and actual['sha256'] == entry['sha256']
            results.append((name, 'ok' if matches else 'changed'))
    return results
