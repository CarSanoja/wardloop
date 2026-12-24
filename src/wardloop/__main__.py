"""Module entry point for `python -m wardloop`."""

from __future__ import annotations

import sys

from wardloop.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
