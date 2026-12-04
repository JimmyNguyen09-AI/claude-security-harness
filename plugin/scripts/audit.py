#!/usr/bin/env python3
"""Run with python3 -I -B to isolate imports from project environment settings."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from audit_core.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
