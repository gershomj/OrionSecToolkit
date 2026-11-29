"""Review a saved HTTP header block."""
from collections import Counter

# Direct script execution starts Python in tools/, not the checkout root.
if __package__ in (None, ''):
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from orionsec.command import run_tool
from orionsec.inputs import _orion_read


_ORION_HEADERS = {
    'strict-transport-security': 'Check applicability on HTTPS responses.',
    'content-security-policy': 'Review a CSP appropriate to the application.',
    'x-content-type-options': 'Check whether nosniff is set.',
    'referrer-policy': 'Choose a referrer policy for the site.',
    'permissions-policy': 'Review browser feature permissions.',
}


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


ORION_SPEC = ('Review a saved HTTP header block', orion_headers,
              (('file', 'Header export path', False),))


def main(orion_argv=None):
    return run_tool('orion_headers.py', ORION_SPEC, orion_argv)


if __name__ == '__main__':
    raise SystemExit(main())
