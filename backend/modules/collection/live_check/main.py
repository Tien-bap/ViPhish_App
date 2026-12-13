"""Live Check is executed by the official RAM/IPC capture worker before Playwright."""

import sys

from backend.cli import main as official_main


def main(argv=None):
    return official_main(["capture", *(sys.argv[1:] if argv is None else argv)])


if __name__ == "__main__":
    raise SystemExit(main())
