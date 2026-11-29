"""Argument parsing and JSON output shared by standalone and managed tools."""
import argparse
import json
import sys


def configure_tool(orion_parser, orion_fields):
    orion_parser.add_argument('--detail', action='store_true', help='Include detailed analysis')
    for orion_flag, orion_prompt, orion_optional in orion_fields:
        if orion_optional and not orion_flag.startswith('--'):
            orion_parser.add_argument(orion_flag, help=orion_prompt, nargs='?')
        else:
            orion_parser.add_argument(orion_flag, help=orion_prompt)


def dispatch_tool(orion_spec, orion_args):
    _, orion_handler, orion_fields = orion_spec
    try:
        orion_values = [getattr(orion_args, orion_flag.lstrip('-')) for orion_flag, _, _ in orion_fields]
        orion_result, orion_status = orion_handler(*orion_values, orion_detail=orion_args.detail)
    except (OSError, ValueError, RecursionError) as orion_error:
        print(f'Orion error: {str(orion_error)!r}', file=sys.stderr)
        return 2
    print(json.dumps(orion_result, indent=2, sort_keys=True))
    return orion_status


def run_tool(orion_prog, orion_spec, orion_argv=None):
    orion_label, _, orion_fields = orion_spec
    orion_parser = argparse.ArgumentParser(prog=orion_prog, description=orion_label)
    configure_tool(orion_parser, orion_fields)
    return dispatch_tool(orion_spec, orion_parser.parse_args(orion_argv))
