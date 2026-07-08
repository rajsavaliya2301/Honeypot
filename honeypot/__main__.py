"""
Honeypot — Main Entry Point.

Allows running the honeypot directly with:
    python -m honeypot <command>
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from honeypot.cli import main  # noqa: E402

if __name__ == "__main__":
    main()
