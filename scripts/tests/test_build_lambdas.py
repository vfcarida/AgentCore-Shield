"""The Lambda packaging script: deterministic zips, the declared handlers exist, and the stacks agree with it."""
from __future__ import annotations

import importlib.util
import json
import re
import sys
import zipfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("build_lambdas", REPO / "scripts" / "build_lambdas.py")
build_lambdas = importlib.util.module_from_spec(spec)
sys.modules["build_lambdas"] = build_lambdas
spec.loader.exec_module(build_lambdas)


def test_zip_directory_is_deterministic_and_independent_of_file_order_and_time(tmp_path):
    source = tmp_path / "src"
    (source / "pkg").mkdir(parents=True)
    (source / "b.py").write_text("b = 2\n")
    (source / "pkg" / "a.py").write_text("a = 1\n")
    first, second = tmp_path / "one.zip", tmp_path / "two.zip"
    build_lambdas.zip_directory(source, first)
    import os
    import time

    time.sleep(1.1)
    os.utime(source / "b.py", (time.time(), time.time()))  # a newer modification time must not change the bytes
    build_lambdas.zip_directory(source, second)
    assert first.read_bytes() == second.read_bytes()
    with zipfile.ZipFile(first) as z:
        assert z.namelist() == ["b.py", "pkg/a.py"]
        assert all(i.date_time == build_lambdas.FIXED_TIME for i in z.infolist())


def test_zip_directory_reports_the_unzipped_size(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "x.bin").write_bytes(b"x" * 1000)
    assert build_lambdas.zip_directory(tmp_path / "src", tmp_path / "x.zip") == 1000


@pytest.mark.parametrize("name", sorted(build_lambdas.LAMBDAS))
def test_every_declared_handler_exists_in_a_declared_package(name):
    spec_ = build_lambdas.LAMBDAS[name]
    module, _, function = str(spec_["handler"]).rpartition(".")
    path = module.replace(".", "/") + ".py"
    found = [p for p in spec_["packages"] if (REPO / p / "src" / path).is_file()]  # type: ignore[union-attr]
    assert found, f"{spec_['handler']} is not in any of {spec_['packages']}"
    assert re.search(rf"^def {function}\(", (REPO / found[0] / "src" / path).read_text(encoding="utf-8"), re.MULTILINE)


def test_the_runtime_provided_libraries_are_not_packaged():
    assert {"boto3", "botocore"} <= set(build_lambdas.PROVIDED_BY_RUNTIME)
    assert set(build_lambdas.PLATFORMS) == {"arm64", "x86_64"}


def test_the_stacks_read_the_function_names_and_handlers_from_the_manifest_keys():
    """Terraform and CDK look the functions up by these keys in manifest.json."""
    tf = (REPO / "infra" / "terraform" / "modules" / "lambdas" / "main.tf").read_text(encoding="utf-8")
    cdk = (REPO / "infra" / "cdk" / "lib" / "lambdas.ts").read_text(encoding="utf-8")
    for key in build_lambdas.LAMBDAS:
        assert f'"{key}"' in tf and f'"{key}"' in cdk, key


def test_the_fixture_manifest_has_the_shape_the_build_writes():
    fixture = json.loads((REPO / "infra" / "terraform" / "modules" / "lambdas" / "tests" / "fixtures" / "package" / "manifest.json").read_text(encoding="utf-8"))
    assert set(fixture) == {"architecture", "python", "functions", "pins_sha256"}
    assert set(fixture["functions"]) == set(build_lambdas.LAMBDAS)
    for name, f in fixture["functions"].items():
        assert set(f) == {"handler", "file", "sha256", "zipped_bytes", "unzipped_bytes"}
        assert f["handler"] == build_lambdas.LAMBDAS[name]["handler"]


def test_the_environment_variables_the_stacks_set_are_the_ones_the_handlers_read():
    """A variable that no handler reads is a typo; a variable a handler requires and no stack sets breaks the function."""
    tf = (REPO / "infra" / "terraform" / "modules" / "lambdas" / "main.tf").read_text(encoding="utf-8")
    cdk = (REPO / "infra" / "cdk" / "lib" / "lambdas.ts").read_text(encoding="utf-8")
    pin = (REPO / "interceptors" / "mcp-schema-pin-guard" / "src" / "mcp_schema_pin_guard" / "handler.py").read_text(encoding="utf-8")
    memory = (REPO / "interceptors" / "memory-poisoning-guard" / "src" / "memory_poisoning_guard" / "config.py").read_text(encoding="utf-8")
    required = {"GATEWAY_NAME", "PIN_STORE", "PIN_SSM_PARAMETER", "TOOL_SCHEMA_BUCKETS", "ALERT_TOPIC_ARN", "BASELINE_TABLE", "RATE_TABLE"}
    for name in required:
        assert name in pin + memory, f"no handler reads {name}"
        assert name in tf and name in cdk, f"a stack does not set {name}"
