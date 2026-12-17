"""The canary package: the right layout, the same bytes every time, the same source as the CDK stack."""
from __future__ import annotations

import json
import sys
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))

import build_canary


def test_the_zip_holds_the_script_where_the_python_runtime_reads_it(tmp_path):
    manifest = build_canary.build(tmp_path)
    with zipfile.ZipFile(tmp_path / "gateway-canary.zip") as z:
        assert z.namelist() == ["python/gateway_canary.py"]
        assert z.read("python/gateway_canary.py") == build_canary.SOURCE.read_bytes().replace(b"\r\n", b"\n")
    assert manifest["handler"] == "gateway_canary.handler"
    assert json.loads((tmp_path / "manifest.json").read_text(encoding="utf-8")) == manifest


def test_a_rebuild_gives_the_same_bytes(tmp_path):
    first = build_canary.build(tmp_path / "a")
    second = build_canary.build(tmp_path / "b")
    assert first == second
    assert (tmp_path / "a" / "gateway-canary.zip").read_bytes() == (tmp_path / "b" / "gateway-canary.zip").read_bytes()


def test_the_handler_in_the_manifest_is_a_function_of_the_script():
    source = build_canary.SOURCE.read_text(encoding="utf-8")
    module, function = build_canary.HANDLER.split(".")
    assert build_canary.SOURCE.stem == module
    assert f"def {function}(event: Any, context: Any)" in source


def test_the_script_uses_the_standard_library_only():
    """The Synthetics runtime installs nothing: any import outside the standard library and its own package would fail there."""
    import ast

    allowed_third_party = {"aws_synthetics"}
    tree = ast.parse(build_canary.SOURCE.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        names = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""] if isinstance(node, ast.ImportFrom) else []
        for name in names:
            top = name.split(".")[0]
            assert top in sys.stdlib_module_names or top in allowed_third_party, f"{name} is not in the standard library"
