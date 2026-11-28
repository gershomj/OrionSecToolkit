"""Command line for Orion Evidence."""

import argparse
import json
import os
import sys
from collections import Counter
from pathlib import Path

from . import manifest as orion_manifest


def _orion_parser():
    orion_parser = argparse.ArgumentParser(description='Create or verify local evidence manifests')
    orion_commands = orion_parser.add_subparsers(dest='action', required=True)
    for orion_action in ('create', 'verify'):
        orion_command = orion_commands.add_parser(orion_action)
        orion_command.add_argument('directory', type=Path)
        orion_command.add_argument('manifest', type=Path)
        if orion_action == 'create':
            orion_command.add_argument('files', nargs='+', help='Names of files directly in directory')
        else:
            orion_command.add_argument('--detail', action='store_true', help='Print verification results as JSON')
    return orion_parser


def _orion_create(orion_root_fd, orion_path, orion_names):
    orion_payload = json.dumps(orion_manifest.create(orion_root_fd, orion_names), indent=2) + '\n'
    orion_output_fd = os.open(orion_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(orion_output_fd, 'w', encoding='utf-8') as orion_output:
        orion_output.write(orion_payload)
    print(f'Created {str(orion_path)!r}')
    return 0


def _orion_verify(orion_root_fd, orion_path, orion_detail=False):
    orion_payload = json.loads(orion_path.read_text(encoding='utf-8'))
    orion_results = orion_manifest.verify(orion_root_fd, orion_payload)
    if orion_detail:
        orion_counts = Counter(orion_state for orion_name, orion_state in orion_results)
        print(json.dumps({'counts': dict(orion_counts),
                          'files': [{'name': orion_name, 'status': orion_state}
                                    for orion_name, orion_state in orion_results]}, indent=2))
        return int(orion_counts['ok'] != len(orion_results))
    orion_status = 0
    for orion_name, orion_state in orion_results:
        print(f'{orion_state}: {orion_name!r}')
        if orion_state != 'ok':
            orion_status = 1
    return orion_status


def main(orion_argv=None):
    orion_args = _orion_parser().parse_args(orion_argv)
    try:
        orion_root_fd = os.open(orion_args.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            if orion_args.action == 'create':
                return _orion_create(orion_root_fd, orion_args.manifest, orion_args.files)
            return _orion_verify(orion_root_fd, orion_args.manifest, orion_args.detail)
        finally:
            os.close(orion_root_fd)
    except (OSError, ValueError, RecursionError) as orion_error:
        print(f'Evidence error: {str(orion_error)!r}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
