#!/usr/bin/env python3
"""Build the CloudWatch Synthetics canary package that the Terraform module uploads.

    uv run python scripts/build_canary.py                  # into dist/canary/
    uv run python scripts/build_canary.py --out DIR

Output in the directory:

* ``gateway-canary.zip``: one entry, ``python/gateway_canary.py``, the layout that the Synthetics Python runtime reads.
  The zip is deterministic (fixed timestamp and mode), so a rebuild changes nothing.
* ``manifest.json``: the handler, the file name and the SHA-256 of the zip.

The CDK stack reads ``tools/canary/src/gateway_canary.py`` directly. Both stacks run the same bytes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SOURCE = REPO / "tools" / "canary" / "src" / "gateway_canary.py"
DEFAULT_OUT = REPO / "dist" / "canary"
HANDLER = "gateway_canary.handler"
ARCHIVE_PATH = "python/gateway_canary.py"
ZIP_NAME = "gateway-canary.zip"
FIXED_TIME = (1980, 1, 1, 0, 0, 0)


def build(out: Path = DEFAULT_OUT) -> dict[str, str]:
    """Write the zip and the manifest into ``out`` and return the manifest."""
    out.mkdir(parents=True, exist_ok=True)
    data = SOURCE.read_bytes().replace(b"\r\n", b"\n")  # the same bytes on every platform
    zip_path = out / ZIP_NAME
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        info = zipfile.ZipInfo(ARCHIVE_PATH, date_time=FIXED_TIME)
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = 0o644 << 16
        archive.writestr(info, data)
    manifest = {"file": ZIP_NAME, "handler": HANDLER, "sha256": hashlib.sha256(zip_path.read_bytes()).hexdigest()}
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args()
    manifest = build(args.out)
    print(f"{manifest['file']}: sha256 {manifest['sha256'][:12]}")


if __name__ == "__main__":
    main()
