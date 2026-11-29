"""Create or verify an evidence manifest."""
import os
import sys

# Direct script execution starts Python in tools/, not the checkout root.
if __package__ in (None, ''):
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

ORION_LABEL = 'Create or verify an evidence manifest'


def available():
    return (hasattr(os, 'O_NOFOLLOW') and hasattr(os, 'O_DIRECTORY')
            and os.open in os.supports_dir_fd)


def main(orion_argv=None):
    if not available():
        print('Evidence requires a platform with directory-relative, no-follow file operations. The other tools remain available.', file=sys.stderr)
        return 2
    from tools.evidence.cli import main as orion_evidence_main

    return orion_evidence_main(orion_argv)


if __name__ == '__main__':
    raise SystemExit(main())
