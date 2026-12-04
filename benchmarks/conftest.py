"""Make `shield_bench` and `shield_redteam` importable for every test under benchmarks/."""
import sys
from pathlib import Path

for p in (Path(__file__).resolve().parent, Path(__file__).resolve().parents[1] / "red-team"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))
