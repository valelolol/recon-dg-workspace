"""Allow ``python -m src.desktop`` to launch the desktop app."""

from __future__ import annotations

import sys

from src.desktop.app import main

if __name__ == "__main__":
    sys.exit(main())
