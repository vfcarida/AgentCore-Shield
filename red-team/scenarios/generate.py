#!/usr/bin/env python3
"""Write or check the scenario files: ``python red-team/scenarios/generate.py [--check]``."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from shield_redteam.generator import main

if __name__ == "__main__":
    sys.exit(main())
