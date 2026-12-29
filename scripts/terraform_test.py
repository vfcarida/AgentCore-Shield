"""Run the Terraform tests locally the way CI does, without filling the disk.

    uv run python scripts/terraform_test.py                     # fmt, root validate and test, every module
    uv run python scripts/terraform_test.py lambdas hitl        # only these modules (the root is skipped)
    uv run python scripts/terraform_test.py --root-only

Each module's ``terraform init`` downloads the AWS providers (about 0.8 GB). Run naively over eighteen modules, that
filled the disk twice. This runner:

- points every init at one shared plugin cache (``TF_PLUGIN_CACHE_DIR``), so a provider version is downloaded once;
- deletes a module's ``.terraform`` directory after its test, pass or fail (the module lock files are gitignored);
- stops before a module when less than ``--min-free-gb`` is free, instead of failing half way.

The terraform binary is ``$TERRAFORM`` if set, else ``terraform`` on PATH. No AWS access: the tests use mock providers.
Exit code 1 if any step fails; the summary lists each module and its result.
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import time
from collections.abc import Callable, Sequence
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
ROOT = REPO / "infra" / "terraform"
MODULES = ROOT / "modules"
DEFAULT_CACHE = Path.home() / ".terraform.d" / "plugin-cache"

Runner = Callable[[list[str], Path, dict[str, str]], int]


def run_command(argv: list[str], cwd: Path, env: dict[str, str]) -> int:
    print(f"$ ({cwd.relative_to(REPO).as_posix()}) {' '.join(argv)}", flush=True)
    return subprocess.run(argv, cwd=cwd, env=env, check=False).returncode


def modules_with_tests() -> list[str]:
    return sorted(p.parent.name for p in MODULES.glob("*/tests") if p.is_dir())


def free_gb(path: Path) -> float:
    return shutil.disk_usage(path).free / 1024**3


def clean(module_dir: Path, attempts: int = 10, wait: float = 1.0) -> bool:
    """Delete the module's ``.terraform``. On Windows the provider binary can stay locked for a moment after terraform
    exits (or while an antivirus scans it), so retry. Returns False if the directory is still there."""
    target = module_dir / ".terraform"
    for attempt in range(attempts):
        shutil.rmtree(target, ignore_errors=True)
        if not target.exists():
            return True
        if attempt + 1 < attempts:
            time.sleep(wait)
    return False


def main(argv: Sequence[str] | None = None, runner: Runner = run_command, disk: Callable[[Path], float] = free_gb) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("modules", nargs="*", help="module names under infra/terraform/modules (default: every module with tests)")
    parser.add_argument("--root-only", action="store_true", help="run fmt, validate and the root tests only")
    parser.add_argument("--plugin-cache", type=Path, default=Path(os.environ.get("TF_PLUGIN_CACHE_DIR") or DEFAULT_CACHE))
    parser.add_argument("--min-free-gb", type=float, default=2.0)
    args = parser.parse_args(argv)

    known = modules_with_tests()
    unknown = sorted(set(args.modules) - set(known))
    if unknown:
        parser.error(f"no tests for: {', '.join(unknown)} (modules with tests: {', '.join(known)})")
    terraform = os.environ.get("TERRAFORM") or shutil.which("terraform")
    if not terraform:
        print("terraform not found: install it or set TERRAFORM to its path", file=sys.stderr)
        return 1

    args.plugin_cache.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "TF_PLUGIN_CACHE_DIR": str(args.plugin_cache), "TF_IN_AUTOMATION": "1", "CHECKPOINT_DISABLE": "1"}
    init = [terraform, "init", "-backend=false", "-input=false"]
    results: list[tuple[str, str]] = []

    if not args.modules:
        steps = [[terraform, "fmt", "-check", "-recursive"], init, [terraform, "validate"], [terraform, "test"]]
        code = next((c for c in (runner(s, ROOT, env) for s in steps) if c != 0), 0)
        results.append(("(root)", "pass" if code == 0 else "FAIL"))

    for name in [] if args.root_only else (args.modules or known):
        if disk(REPO) < args.min_free_gb:
            results.append((name, f"skipped: less than {args.min_free_gb:g} GB free"))
            break
        module_dir = MODULES / name
        try:
            code = runner(init, module_dir, env) or runner([terraform, "test"], module_dir, env)
        finally:
            cleaned = clean(module_dir)
        result = "pass" if code == 0 else "FAIL"
        results.append((name, result if cleaned else f"{result} (could not delete .terraform; delete it by hand)"))

    print("\nsummary")
    for name, result in results:
        print(f"  {name:24} {result}")
    return 0 if results and all(r.startswith("pass") for _, r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
