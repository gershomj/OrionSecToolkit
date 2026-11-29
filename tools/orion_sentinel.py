"""Summarize levels in a JSON Lines log."""
import json
from collections import Counter

# Direct script execution starts Python in tools/, not the checkout root.
if __package__ in (None, ''):
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from orionsec.command import run_tool
from orionsec.inputs import _orion_path


_ORION_LINE = 1024 * 1024


_ORION_LEVELS = frozenset(('trace', 'debug', 'info', 'notice', 'warning', 'error', 'critical', 'alert', 'emergency'))


_ORION_ALIASES = {'warn': 'warning', 'fatal': 'critical', 'err': 'error'}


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


ORION_SPEC = ('Summarize levels in a JSON Lines log', orion_sentinel,
              (('file', 'JSON Lines log path', False),))


def main(orion_argv=None):
    return run_tool('orion_sentinel.py', ORION_SPEC, orion_argv)


if __name__ == '__main__':
    raise SystemExit(main())
