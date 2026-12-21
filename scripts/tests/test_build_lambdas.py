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
    module_of = {"request-pipeline": "lambdas", "response-pii-scrubber": "lambdas", "mcp-tools": "mcp-tools", "hitl-register": "hitl", "hitl-callback": "hitl", "registry-publisher": "registry-publisher", "gdpr-erasure": "gdpr-erasure", "tenant-claim": "lambdas"}
    assert set(module_of) == set(build_lambdas.LAMBDAS)
    for key, module in module_of.items():
        tf = (REPO / "infra" / "terraform" / "modules" / module / "main.tf").read_text(encoding="utf-8")
        cdk = (REPO / "infra" / "cdk" / "lib" / f"{module}.ts").read_text(encoding="utf-8")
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

@pytest.mark.parametrize(
    ("module", "source", "names"),
    [
        ("mcp-tools", "tools/mcp-lambdas/src/shield_mcp_lambdas", {"CUSTOMERS_TABLE", "ORDERS_TABLE", "CLAIMS_TABLE", "ISSUES_TABLE", "REPO_TABLE", "APPROVALS_TABLE", "ADVERSARIAL_FIXTURES"}),
        ("hitl", "tools/step-functions/src/shield_hitl", {"APPROVALS_TABLE", "APPROVAL_TOPIC_ARN", "TENANT_CLAIM"}),
        ("gdpr-erasure", "tools/gdpr-erasure/src/shield_erasure", {"MEMORY_ID", "BASELINE_TABLE", "RATE_TABLE", "AUDIT_TABLE", "APPROVALS_TABLE", "APPROVALS_MODE", "NAMESPACE_TEMPLATE"}),
        ("registry-publisher", "tools/registry-publisher/src/registry_publisher", {"REGISTRY_ID", "MANIFEST_BUCKET", "CARD_KMS_KEY_ID", "MANIFEST_KID", "S3_KMS_KEY_ID", "CLOUDFRONT_DISTRIBUTION_ID"}),
    ],
)
def test_the_settings_the_stacks_give_the_workload_functions_are_the_ones_the_handlers_read(module, source, names):
    """The same check as for the interceptors: a variable that no handler reads is a typo; one that a handler requires and a stack lacks breaks the function."""
    code = "\n".join(p.read_text(encoding="utf-8") for p in (REPO / source).glob("*.py"))
    tf = (REPO / "infra" / "terraform" / "modules" / module / "main.tf").read_text(encoding="utf-8")
    cdk = (REPO / "infra" / "cdk" / "lib" / f"{module}.ts").read_text(encoding="utf-8")
    for name in names:
        assert name in code, f"no handler reads {name}"
        assert name in tf and name in cdk, f"a stack does not set {name}"

ADOT_FILES = (
    "infra/terraform/modules/lambda-function/main.tf",
    "infra/cdk/lib/lambda-function.ts",
)


@pytest.mark.parametrize("path", ADOT_FILES)
def test_the_adot_configuration_exists_once_per_stack_and_every_function_uses_it(path):
    """ADOT is configured in the shared function module only; the interceptors, the tools, the approval and the publisher use it."""
    text = (REPO / path).read_text(encoding="utf-8")
    for needed in (
        "AWS_LAMBDA_EXEC_WRAPPER", "/opt/otel-instrument", "OTEL_SERVICE_NAME", "tracecontext,baggage,xray",
        "parentbased_traceidratio", "OTEL_TRACES_SAMPLER_ARG", "OTEL_METRICS_EXPORTER", "OTEL_LOGS_EXPORTER",
        "xray:PutTraceSegments", "xray:PutTelemetryRecords",
    ):
        assert needed in text, f"{path} does not set {needed}"
    # `xray` is not a valid trace exporter: the layer's own collector sends the traces (docs/ADOT_LAMBDA.md).
    assert not re.search(r"^\s*OTEL_TRACES_EXPORTER\s*[=:]", text, re.MULTILINE), f"{path} sets OTEL_TRACES_EXPORTER"

@pytest.mark.parametrize("path", ["infra/terraform/modules/lambdas/main.tf", "infra/cdk/lib/lambdas.ts"])
def test_the_interceptors_no_longer_carry_their_own_copy_of_the_adot_configuration(path):
    text = (REPO / path).read_text(encoding="utf-8")
    assert "AWS_LAMBDA_EXEC_WRAPPER" not in text and "OTEL_PROPAGATORS" not in text, f"{path} has its own ADOT settings"
    assert "lambda-function" in text, f"{path} does not use the shared function module"

def _fake_build(tmp_path: Path, *, handler_module_present: bool = True) -> Path:
    """A build directory that holds every function in LAMBDAS, with tiny zips."""
    out = tmp_path / "dist"
    out.mkdir()
    functions = {}
    for name, spec in build_lambdas.LAMBDAS.items():
        module = str(spec["handler"]).rpartition(".")[0].replace(".", "/") + ".py"
        zipped = out / f"{name}.zip"
        with zipfile.ZipFile(zipped, "w") as archive:
            archive.writestr(module if handler_module_present else "other.py", "def lambda_handler(event, context):\n    return {}\n")
        with zipfile.ZipFile(zipped) as archive:
            unzipped = sum(i.file_size for i in archive.infolist())
        functions[name] = {"handler": spec["handler"], "file": zipped.name, "sha256": build_lambdas.sha256(zipped), "zipped_bytes": zipped.stat().st_size, "unzipped_bytes": unzipped}
    pins = out / "pins.json"
    pins.write_text("{}\n", encoding="utf-8")
    manifest = {"architecture": "arm64", "python": "3.12", "functions": functions, "pins_sha256": build_lambdas.sha256(pins)}
    (out / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return out


def test_verify_accepts_a_sound_build(tmp_path):
    out = _fake_build(tmp_path)
    assert build_lambdas.verify(out) == []
    assert build_lambdas.main(["--verify", str(out)]) == 0


def test_verify_finds_a_zip_that_changed_after_the_manifest_was_written(tmp_path):
    out = _fake_build(tmp_path)
    with zipfile.ZipFile(out / "mcp-tools.zip", "a") as archive:
        archive.writestr("extra.py", "x = 1\n")
    problems = build_lambdas.verify(out)
    assert any("mcp-tools" in p and "hash" in p for p in problems), problems


def test_verify_finds_a_zip_without_its_handler_module(tmp_path):
    problems = build_lambdas.verify(_fake_build(tmp_path, handler_module_present=False))
    assert len(problems) == len(build_lambdas.LAMBDAS) and all("is not in the zip" in p for p in problems), problems


def test_verify_finds_a_missing_function_a_missing_file_and_changed_pins(tmp_path):
    out = _fake_build(tmp_path)
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    del manifest["functions"]["hitl-callback"]
    (out / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    (out / "registry-publisher.zip").unlink()
    (out / "pins.json").write_text('{"changed": true}\n', encoding="utf-8")
    problems = " | ".join(build_lambdas.verify(out))
    assert "hitl-callback: not in the manifest" in problems and "registry-publisher.zip is missing" in problems and "pins.json" in problems


def test_verify_reports_an_unreadable_manifest_without_raising(tmp_path):
    assert build_lambdas.verify(tmp_path) == ["manifest.json cannot be read: FileNotFoundError"]
    (tmp_path / "manifest.json").write_text("{not json", encoding="utf-8")
    assert build_lambdas.verify(tmp_path)[0].startswith("manifest.json cannot be read")
    assert build_lambdas.main(["--verify", str(tmp_path)]) == 1


def test_the_install_is_not_editable_so_the_zip_holds_the_sdk_code(monkeypatch, tmp_path):
    """A workspace dependency used to install as an editable .pth: the SDK was missing from every zip."""
    seen: list[list[str]] = []
    monkeypatch.setattr(build_lambdas, "_run", seen.append)
    build_lambdas.install(["packages/strands-agentcore-shield"], tmp_path, "arm64")
    assert "--no-editable" in seen[0]


def test_an_editable_install_in_the_package_fails_the_build(monkeypatch, tmp_path):
    def fake_run(_command: list[str]) -> None:
        (tmp_path / "_editable_impl_strands_agentcore_shield.pth").write_text("/some/dev/path", encoding="utf-8")

    monkeypatch.setattr(build_lambdas, "_run", fake_run)
    with pytest.raises(build_lambdas.BuildError, match="editable"):
        build_lambdas.install(["packages/strands-agentcore-shield"], tmp_path, "arm64")
