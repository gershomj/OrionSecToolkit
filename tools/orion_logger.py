"""Normalize an incident event export to a UTC timeline."""
import json
from datetime import datetime, timezone

# Direct script execution starts Python in tools/, not the checkout root.
if __package__ in (None, ''):
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from orionsec.command import run_tool
from orionsec.inputs import _orion_read, _orion_unique, _orion_string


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


ORION_SPEC = ('Normalize an incident event export to a UTC timeline', orion_logger,
              (('file', 'Event JSON Lines export path', False),))


def main(orion_argv=None):
    return run_tool('orion_logger.py', ORION_SPEC, orion_argv)


if __name__ == '__main__':
    raise SystemExit(main())
