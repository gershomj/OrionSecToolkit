"""Shared registry for the command-line and interactive interfaces."""
import argparse
import json
import os
import sys

from . import offline as orion_offline
from .operations import orion_logger, orion_shield, orion_visualizer
from .recon import orion_recon

# Each argument specifies its CLI spelling, its prompt, and whether it is optional.
_ORION_CATALOG = {
    'hash': ('Calculate or verify SHA-256', orion_offline.orion_hash,
             (('file', 'File path', False), ('--expect', 'Expected SHA-256 (optional)', True))),
    'cidr': ('Calculate IPv4/IPv6 subnet bounds', orion_offline.orion_cidr,
             (('network', 'CIDR network', False), ('address', 'Address to check (optional)', True))),
    'headers': ('Review a saved HTTP header block', orion_offline.orion_headers,
                (('file', 'Header export path', False),)),
    'sentinel': ('Summarize levels in a JSON Lines log', orion_offline.orion_sentinel,
                 (('file', 'JSON Lines log path', False),)),
    'report': ('Summarize findings by severity', orion_offline.orion_report,
               (('file', 'Findings JSON path', False),)),
    'inventory': ('Compare two asset inventories', orion_offline.orion_inventory,
                  (('before', 'Before export path', False), ('after', 'After export path', False))),
    'recon': ('Reconcile an asset register with a saved observation export', orion_recon,
              (('baseline', 'Asset register path', False), ('observed', 'Observation export path', False))),
    'shield': ('Match an installed-package export to supplied advisories', orion_shield,
               (('packages', 'Package export path', False), ('advisories', 'Advisory export path', False))),
    'logger': ('Normalize an incident event export to a UTC timeline', orion_logger,
               (('file', 'Event JSON Lines export path', False),)),
    'visualizer': ('Draw declared links from a local asset export', orion_visualizer,
                   (('file', 'Asset topology export path', False),)),
}


def _orion_evidence_available():
    return (hasattr(os, 'O_NOFOLLOW') and hasattr(os, 'O_DIRECTORY')
            and os.open in os.supports_dir_fd)


def _orion_parser():
    orion_parser = argparse.ArgumentParser(prog='orionsec', description='OrionSecToolkit offline defensive utilities')
    orion_subcommands = orion_parser.add_subparsers(dest='command')
    orion_subcommands.add_parser('menu', help='Open the interactive tool picker')
    orion_subcommands.add_parser('list', help='List available tools')
    orion_subcommands.add_parser('evidence', help='Create or verify an evidence manifest (supported POSIX systems)')
    for orion_name, (orion_label, _, orion_fields) in _ORION_CATALOG.items():
        orion_command = orion_subcommands.add_parser(orion_name, help=orion_label, description=orion_label)
        orion_command.add_argument('--detail', action='store_true', help='Include detailed analysis')
        for orion_flag, orion_prompt, orion_optional in orion_fields:
            if orion_optional and not orion_flag.startswith('--'):
                orion_command.add_argument(orion_flag, help=orion_prompt, nargs='?')
            else:
                orion_command.add_argument(orion_flag, help=orion_prompt)
    return orion_parser


def _orion_evidence(orion_args):
    if not _orion_evidence_available():
        print('Evidence requires a platform with directory-relative, no-follow file operations. The other tools remain available.', file=sys.stderr)
        return 2
    from tools.evidence.cli import main as orion_evidence_main

    return orion_evidence_main(orion_args)


def _orion_list():
    for orion_name, (orion_label, _, _) in _ORION_CATALOG.items():
        print(f'{orion_name}: {orion_label}')
    print('evidence: Create or verify an evidence manifest' + ('' if _orion_evidence_available() else ' (unavailable on this OS)'))


def _orion_menu(orion_parser):
    orion_names = tuple(_ORION_CATALOG) + (('evidence',) if _orion_evidence_available() else ())
    while True:
        print('\nOrionSecToolkit')
        for orion_index, orion_name in enumerate(orion_names, 1):
            orion_label = 'Create or verify an evidence manifest' if orion_name == 'evidence' else _ORION_CATALOG[orion_name][0]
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
                _orion_evidence(orion_args if orion_action == 'create' else [*orion_args, '--detail'])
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
    _, orion_handler, orion_fields = _ORION_CATALOG[orion_args.command]
    try:
        orion_result, orion_status = orion_handler(*(getattr(orion_args, orion_flag.lstrip('-'))
                                                     for orion_flag, _, _ in orion_fields),
                                                   orion_detail=orion_args.detail)
    except (OSError, ValueError, RecursionError) as orion_error:
        print(f'Orion error: {str(orion_error)!r}', file=sys.stderr)
        return 2
    print(json.dumps(orion_result, indent=2, sort_keys=True))
    return orion_status


def main(orion_argv=None):
    orion_argv = list(sys.argv[1:] if orion_argv is None else orion_argv)
    orion_parser = _orion_parser()
    if orion_argv[:1] == ['evidence']:
        return _orion_evidence(orion_argv[1:])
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
