#!/usr/bin/env python3
"""Stop gate: run property-based tests in red-team/pbt if any exist.

If tests exist and fail, print a block decision to STDOUT. Always exits 0.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PBT_DIR = ROOT / "red-team" / "pbt"
BLOCK = {"decision": "block", "reason": "PBT invariants failed — fix before stopping."}


def main() -> int:
    if not PBT_DIR.is_dir() or not any(PBT_DIR.rglob("test_*.py")):
        return 0
    try:
        result = subprocess.run(
            [sys.executable, "-m", "pytest", str(PBT_DIR), "-q", "-x"],
            cwd=ROOT,
            capture_output=True,
            timeout=600,
            check=False,  # the exit code is read below
        )
        failed = result.returncode not in (0, 5)  # 5 = no tests collected
    except Exception:  # noqa: BLE001 - any failure to run the gate counts as a failure
        failed = True
    if failed:
        sys.stdout.reconfigure(encoding="utf-8")
        print(json.dumps(BLOCK, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
