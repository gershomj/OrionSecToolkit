"""Command line for Orion Evidence."""

import argparse
import json
import os
import sys
from pathlib import Path

from . import manifest


def main(argv=None):
    parser = argparse.ArgumentParser(description='Create or verify local evidence manifests')
    sub = parser.add_subparsers(dest='action', required=True)
    for action in ('create', 'verify'):
        cmd = sub.add_parser(action)
        cmd.add_argument('directory', type=Path)
        cmd.add_argument('manifest', type=Path)
        if action == 'create':
            cmd.add_argument('files', nargs='+', help='Names of files directly in directory')
    args = parser.parse_args(argv)
    try:
        fd = os.open(args.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            if args.action == 'create':
                payload = json.dumps(manifest.create(fd, args.files), indent=2) + '\n'
                out = os.open(args.manifest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(out, 'w', encoding='utf-8') as stream:
                    stream.write(payload)
                print(f'Created {str(args.manifest)!r}')
                return 0
            payload = json.loads(args.manifest.read_text(encoding='utf-8'))
            results = manifest.verify(fd, payload)
            for name, state in results:
                print(f'{state}: {name!r}')
            return int(any(state != 'ok' for _, state in results))
        finally:
            os.close(fd)
    except (OSError, ValueError, RecursionError) as error:
        print(f'Evidence error: {str(error)!r}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
