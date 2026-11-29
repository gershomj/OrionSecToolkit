"""Summarize findings by severity."""
import json
from collections import Counter

# Direct script execution starts Python in tools/, not the checkout root.
if __package__ in (None, ''):
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from orionsec.command import run_tool
from orionsec.inputs import _orion_read


_ORION_SEVERITIES = frozenset(('info', 'low', 'medium', 'high', 'critical'))


_ORION_STATES = frozenset(('open', 'in_progress', 'resolved', 'accepted'))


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


ORION_SPEC = ('Summarize findings by severity', orion_report,
              (('file', 'Findings JSON path', False),))


def main(orion_argv=None):
    return run_tool('orion_report.py', ORION_SPEC, orion_argv)


if __name__ == '__main__':
    raise SystemExit(main())
