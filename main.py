"""OrionSecToolkit launcher: select a tool or run a named command."""
import sys

from orionsec.cli import main


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:] or ['menu']))
