#!/usr/bin/env python3
"""Build the Lambda deployment packages and the tool pin manifest that the IaC stacks read.

    uv run python scripts/build_lambdas.py                 # arm64 (default), into dist/lambdas/
    uv run python scripts/build_lambdas.py --arch x86_64

Output in ``dist/lambdas/``:

* ``<name>.zip``: the function code and its dependencies, built for Linux and Python 3.12. boto3 and botocore are
  left out because the Lambda Python runtime provides them.
* ``pins.json``: the tool definition fingerprints (``mcp_schema_pin_guard.manifest_cli``), stored by the stacks in
  an SSM parameter for the schema pin guard.
* ``manifest.json``: the name, handler, size and SHA-256 of every zip and the SHA-256 of ``pins.json``. Terraform
  and CDK use the hash, so a rebuilt package that differs changes the function.

The zips are deterministic: the same sources and the same lock file give the same bytes (sorted entries, fixed
timestamps), so a rebuild alone does not redeploy anything. ``dist/`` is not committed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
DIST = REPO / "dist" / "lambdas"
SCHEMAS = REPO / "tools" / "mcp-lambdas" / "schemas"

SDK = "packages/strands-agentcore-shield"
HITL = "tools/step-functions"
LAMBDAS: dict[str, dict[str, object]] = {
    "request-pipeline": {
        "handler": "request_pipeline.handler.lambda_handler",
        "packages": [SDK, "interceptors/mcp-schema-pin-guard", "interceptors/memory-poisoning-guard", "interceptors/request-pipeline"],
    },
    "response-pii-scrubber": {
        "handler": "response_pii_scrubber.handler.lambda_handler",
        "packages": [SDK, "interceptors/response-pii-scrubber"],
    },
    # One Lambda behind all the Gateway tool targets (tools/mcp-lambdas). It uses the approvals store for tokens.
    "mcp-tools": {
        "handler": "shield_mcp_lambdas.handler.lambda_handler",
        "packages": [SDK, HITL, "tools/mcp-lambdas"],
    },
    # Human approval: the task the state machine waits on, and the API behind the approval card.
    "hitl-register": {
        "handler": "shield_hitl.hitl_register.lambda_handler",
        "packages": [SDK, HITL],
    },
    "hitl-callback": {
        "handler": "shield_hitl.hitl_callback.lambda_handler",
        "packages": [SDK, HITL],
    },
    # GDPR Article 17: erase one person from Memory, the guard tables and the approvals. Invoked with IAM only.
    "gdpr-erasure": {
        "handler": "shield_erasure.handler.lambda_handler",
        "packages": [SDK, "tools/gdpr-erasure"],
    },
    "registry-publisher": {
        "handler": "registry_publisher.handler.lambda_handler",
        "packages": [SDK, "tools/registry-publisher"],
    },
    # Cognito pre token generation trigger: the tenant claim. Standard library only (Cognito allows 5 seconds).
    "tenant-claim": {
        "handler": "shield_tenant_claim.handler.lambda_handler",
        "packages": ["tools/cognito-tenant-claim"],
    },
}

# The Lambda Python runtime ships these, so they stay out of the package.
PROVIDED_BY_RUNTIME = ("boto3", "botocore", "s3transfer", "jmespath", "dateutil", "python_dateutil", "six", "urllib3")
PLATFORMS = {"arm64": "aarch64-manylinux2014", "x86_64": "x86_64-manylinux2014"}
MAX_UNZIPPED_BYTES = 250 * 1024 * 1024  # the Lambda limit
FIXED_TIME = (1980, 1, 1, 0, 0, 0)


class BuildError(Exception):
    """Raised when a package cannot be built or exceeds a Lambda limit."""


def _run(command: list[str]) -> None:
    result = subprocess.run(command, cwd=REPO, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise BuildError(f"{' '.join(command[:4])} failed: {result.stderr.strip()[-600:]}")


def install(packages: list[str], target: Path, arch: str) -> None:
    """Install the workspace packages and their dependencies for Linux into ``target``."""
    _run([
        "uv", "pip", "install", "--quiet", "--no-editable", "--target", str(target),
        "--python-platform", PLATFORMS[arch], "--python-version", "3.12",
        *[str(REPO / p) for p in packages],
    ])
    # A workspace dependency installs as an editable .pth that points at this machine, so its code would not be in
    # the zip and the function would fail to import it. --no-editable prevents it; this stops a regression.
    editable = sorted(path.name for path in target.glob("_editable_impl_*.pth"))
    if editable:
        raise BuildError(f"the package holds editable installs, not code: {', '.join(editable)}")
    for name in PROVIDED_BY_RUNTIME:
        for path in list(target.glob(f"{name}")) + list(target.glob(f"{name}-*.dist-info")):
            shutil.rmtree(path, ignore_errors=True)
    for path in target.rglob("__pycache__"):
        shutil.rmtree(path, ignore_errors=True)
    for path in target.glob("*.dist-info/direct_url.json"):
        path.unlink()  # holds the absolute path of this machine


def zip_directory(source: Path, destination: Path) -> int:
    """Write a deterministic zip. Returns the unzipped size in bytes."""
    total = 0
    with zipfile.ZipFile(destination, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for path in sorted(p for p in source.rglob("*") if p.is_file()):
            info = zipfile.ZipInfo(path.relative_to(source).as_posix(), date_time=FIXED_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            data = path.read_bytes()
            total += len(data)
            archive.writestr(info, data)
    return total


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pins_manifest() -> dict:
    sys.path.insert(0, str(REPO / "interceptors" / "mcp-schema-pin-guard" / "src"))
    sys.path.insert(0, str(REPO / "packages" / "strands-agentcore-shield" / "src"))
    from mcp_schema_pin_guard.manifest_cli import manifest_from_schema_dir

    return manifest_from_schema_dir(SCHEMAS)


def build(arch: str, out: Path = DIST, only: list[str] | None = None) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    manifest: dict = {"architecture": arch, "python": "3.12", "functions": {}}
    for name, spec in LAMBDAS.items():
        if only and name not in only:
            continue
        with tempfile.TemporaryDirectory(prefix=f"shield-{name}-") as tmp:
            target = Path(tmp) / "package"
            target.mkdir()
            install(list(spec["packages"]), target, arch)  # type: ignore[arg-type]
            unzipped = zip_directory(target, out / f"{name}.zip")
        if unzipped > MAX_UNZIPPED_BYTES:
            raise BuildError(f"{name}: {unzipped} bytes unzipped is over the Lambda limit of {MAX_UNZIPPED_BYTES}")
        zipped = out / f"{name}.zip"
        manifest["functions"][name] = {
            "handler": spec["handler"], "file": zipped.name, "sha256": sha256(zipped),
            "zipped_bytes": zipped.stat().st_size, "unzipped_bytes": unzipped,
        }
    pins = out / "pins.json"
    pins.write_text(json.dumps(pins_manifest(), indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    manifest["pins_sha256"] = sha256(pins)
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return manifest


def verify(out: Path) -> list[str]:
    """Check a build directory against its own manifest. Returns the problems found (empty when it is sound).

    Every function of LAMBDAS must be there, its zip must match the SHA-256 and the sizes in the manifest, stay under the
    Lambda limit, and hold the module of its handler. pins.json must match its hash too.
    """
    problems: list[str] = []
    try:
        manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return [f"manifest.json cannot be read: {type(exc).__name__}"]
    functions = manifest.get("functions", {})
    for name in sorted(set(LAMBDAS) - set(functions)):
        problems.append(f"{name}: not in the manifest")
    for name, entry in functions.items():
        if name not in LAMBDAS:
            problems.append(f"{name}: not a function of this repository")
            continue
        zipped = out / entry.get("file", "")
        if not zipped.is_file():
            problems.append(f"{name}: {entry.get('file')} is missing")
            continue
        if sha256(zipped) != entry.get("sha256"):
            problems.append(f"{name}: the zip does not match the hash in the manifest")
        if zipped.stat().st_size != entry.get("zipped_bytes"):
            problems.append(f"{name}: the zip size does not match the manifest")
        if entry.get("handler") != LAMBDAS[name]["handler"]:
            problems.append(f"{name}: the handler in the manifest is not the one in LAMBDAS")
        module = str(entry.get("handler", "")).rpartition(".")[0].replace(".", "/") + ".py"
        try:
            with zipfile.ZipFile(zipped) as archive:
                names = set(archive.namelist())
                unzipped = sum(i.file_size for i in archive.infolist())
        except zipfile.BadZipFile:
            problems.append(f"{name}: the file is not a zip")
            continue
        if module not in names:
            problems.append(f"{name}: {module} is not in the zip")
        if unzipped > MAX_UNZIPPED_BYTES:
            problems.append(f"{name}: {unzipped} bytes unzipped is over the Lambda limit")
        if unzipped != entry.get("unzipped_bytes"):
            problems.append(f"{name}: the unzipped size does not match the manifest")
    pins = out / "pins.json"
    if not pins.is_file() or sha256(pins) != manifest.get("pins_sha256"):
        problems.append("pins.json is missing or does not match the manifest")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--arch", choices=sorted(PLATFORMS), default="arm64", help="must match the architecture of the ADOT layer")
    parser.add_argument("--out", type=Path, default=DIST)
    parser.add_argument("--only", action="append", help="build only this function (repeatable)")
    parser.add_argument("--verify", type=Path, metavar="DIR", help="do not build: check the build in DIR against its manifest")
    args = parser.parse_args(argv)
    if args.verify is not None:
        problems = verify(args.verify)
        for problem in problems:
            print(f"verify: {problem}", file=sys.stderr)
        print(f"{args.verify}: {len(problems)} problem(s)")
        return 1 if problems else 0
    try:
        manifest = build(args.arch, args.out, args.only)
    except BuildError as exc:
        print(f"build failed: {exc}", file=sys.stderr)
        return 1
    for name, f in manifest["functions"].items():
        print(f"{name}: {f['zipped_bytes'] / 1e6:.1f} MB zipped, {f['unzipped_bytes'] / 1e6:.1f} MB unzipped, sha256 {f['sha256'][:12]}")
    print(f"pins.json sha256 {manifest['pins_sha256'][:12]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
