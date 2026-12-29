"""`python3 -m image_updater` entry point."""

from __future__ import annotations

import sys
from pathlib import Path

if __package__ in (None, ""):
    _parent = str(Path(__file__).resolve().parent.parent)
    if _parent not in sys.path:
        sys.path.insert(0, _parent)

from image_updater.cli import main

if __name__ == "__main__":
    sys.exit(main())
