"""URLScan provider entrypoint routed through the official TaskService."""

import sys

from backend.cli import main as official_main


def main(argv=None):
    return official_main(["discover", "--source", "urlscan", *(sys.argv[1:] if argv is None else argv)])


if __name__ == "__main__":
    raise SystemExit(main())
