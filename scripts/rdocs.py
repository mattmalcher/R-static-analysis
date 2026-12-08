#!/usr/bin/env python3
"""Old name of scripts/docscan.py, kept so existing commands keep working.

It is the same tool (R and Python chunks); see docscan.py.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from docscan import *  # noqa: E402,F401,F403
from docscan import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
