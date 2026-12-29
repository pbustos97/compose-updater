#!/usr/bin/env python3
"""Thin argv-compatible shim for the generic image updater package.

See docs/image-updater.md for usage, configuration and fail-closed semantics.
"""

import sys
from pathlib import Path

_SCRIPTS = Path(__file__).resolve().parent
if str(_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS))

from image_updater.cli import main

if __name__ == "__main__":
    sys.exit(main(default_root=_SCRIPTS.parent))
