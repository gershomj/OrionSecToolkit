"""Calculate or verify SHA-256."""
import hashlib
import hmac
import re

# Direct script execution starts Python in tools/, not the checkout root.
if __package__ in (None, ''):
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from orionsec.command import run_tool
from orionsec.inputs import _orion_path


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


ORION_SPEC = ('Calculate or verify SHA-256', orion_hash,
              (('file', 'File path', False), ('--expect', 'Expected SHA-256 (optional)', True)))


def main(orion_argv=None):
    return run_tool('orion_hash.py', ORION_SPEC, orion_argv)


if __name__ == '__main__':
    raise SystemExit(main())
