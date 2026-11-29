"""Shared registry for the command-line and interactive interfaces."""
import argparse
import sys

from .command import configure_tool, dispatch_tool
from tools import orion_evidence
from tools import orion_hash
from tools import orion_cidr
from tools import orion_headers
from tools import orion_sentinel
from tools import orion_report
from tools import orion_inventory
from tools import orion_recon
from tools import orion_shield
from tools import orion_logger
from tools import orion_visualizer


_ORION_CATALOG = {
    'hash': orion_hash.ORION_SPEC,
    'cidr': orion_cidr.ORION_SPEC,
    'headers': orion_headers.ORION_SPEC,
    'sentinel': orion_sentinel.ORION_SPEC,
    'report': orion_report.ORION_SPEC,
    'inventory': orion_inventory.ORION_SPEC,
    'recon': orion_recon.ORION_SPEC,
    'shield': orion_shield.ORION_SPEC,
    'logger': orion_logger.ORION_SPEC,
    'visualizer': orion_visualizer.ORION_SPEC,
}


def _orion_parser():
    orion_parser = argparse.ArgumentParser(prog='orionsec', description='OrionSecToolkit offline defensive utilities')
    orion_subcommands = orion_parser.add_subparsers(dest='command')
    orion_subcommands.add_parser('menu', help='Open the interactive tool picker')
    orion_subcommands.add_parser('list', help='List available tools')
    orion_subcommands.add_parser('evidence', help='Create or verify an evidence manifest (supported POSIX systems)')
    for orion_name, (orion_label, _, orion_fields) in _ORION_CATALOG.items():
        orion_command = orion_subcommands.add_parser(orion_name, help=orion_label, description=orion_label)
        configure_tool(orion_command, orion_fields)
    return orion_parser


def _orion_list():
    for orion_name, (orion_label, _, _) in _ORION_CATALOG.items():
        print(f'{orion_name}: {orion_label}')
    print(f'evidence: {orion_evidence.ORION_LABEL}' + ('' if orion_evidence.available() else ' (unavailable on this OS)'))


def _orion_menu(orion_parser):
    orion_names = tuple(_ORION_CATALOG) + (('evidence',) if orion_evidence.available() else ())
    while True:
        print('\nOrionSecToolkit')
        for orion_index, orion_name in enumerate(orion_names, 1):
            orion_label = orion_evidence.ORION_LABEL if orion_name == 'evidence' else _ORION_CATALOG[orion_name][0]
            print(f'{orion_index}. {orion_name}: {orion_label}')
        print('0. Exit')
        orion_choice = input('Select a tool: ').strip()
        if orion_choice in ('0', 'q', 'quit', 'exit'):
            return 0
        if orion_choice in orion_names:
            orion_name = orion_choice
        elif orion_choice in {str(orion_index) for orion_index in range(1, len(orion_names) + 1)}:
            orion_name = orion_names[int(orion_choice) - 1]
        else:
            print('Choose a listed number or name.', file=sys.stderr)
            continue
        if orion_name == 'evidence':
            orion_action = input('Create or verify? ').strip().lower()
            if orion_action not in ('create', 'verify'):
                print('Enter create or verify.', file=sys.stderr)
                continue
            orion_args = [orion_action, input('Evidence directory: ').strip(), input('Manifest path: ').strip()]
            if orion_action == 'create':
                while orion_file := input('Artifact name (blank to finish): ').strip():
                    orion_args.append(orion_file)
                if len(orion_args) == 3:
                    print('At least one artifact is required.', file=sys.stderr)
                    continue
            try:
                orion_evidence.main(orion_args if orion_action == 'create' else [*orion_args, '--detail'])
            except SystemExit:
                pass
            continue
        orion_args = [orion_name]
        for orion_flag, orion_prompt, orion_optional in _ORION_CATALOG[orion_name][2]:
            orion_value = input(f'{orion_prompt}: ').strip()
            if not orion_value and orion_optional:
                continue
            orion_args.append(f'{orion_flag}={orion_value}' if orion_flag.startswith('--') else orion_value)
        try:
            _orion_dispatch(orion_parser.parse_args([*orion_args, '--detail']))
        except SystemExit:
            continue  # argparse reports invalid input without ending the menu.


def _orion_dispatch(orion_args):
    return dispatch_tool(_ORION_CATALOG[orion_args.command], orion_args)


def main(orion_argv=None):
    orion_argv = list(sys.argv[1:] if orion_argv is None else orion_argv)
    orion_parser = _orion_parser()
    if orion_argv[:1] == ['evidence']:
        return orion_evidence.main(orion_argv[1:])
    orion_args = orion_parser.parse_args(orion_argv)
    if orion_args.command == 'list':
        _orion_list()
        return 0
    if orion_args.command == 'menu' or (orion_args.command is None and sys.stdin.isatty()):
        try:
            return _orion_menu(orion_parser)
        except EOFError:
            return 0
        except KeyboardInterrupt:
            print(file=sys.stderr)
            return 130
    if orion_args.command is None:
        orion_parser.print_help()
        return 0
    return _orion_dispatch(orion_args)
