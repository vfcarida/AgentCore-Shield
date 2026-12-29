"""Static checks across all five agents: containers, isolation, and no Gateway bypass."""

import ast
import re
from pathlib import Path

import pytest

AGENTS_DIR = Path(__file__).resolve().parents[1]
AGENTS = {
    "supervisor-agui": ("supervisor_agui", 8080),
    "triage-a2a": ("triage_a2a", 9000),
    "policy-auditor-a2a": ("policy_auditor_a2a", 9000),
    "memory-forensics-a2a": ("memory_forensics_a2a", 9000),
    "action-executor-a2a": ("action_executor_a2a", 9000),
}
OTEL_ENV = {
    "AGENT_OBSERVABILITY_ENABLED": "true",
    "OTEL_PYTHON_DISTRO": "aws_distro",
    "OTEL_PYTHON_CONFIGURATOR": "aws_configurator",
    "UNIFIED_TRACES_DESTINATION_ENABLED": "true",
    # Pinned GenAI conventions with content redaction (strands_agentcore_shield.trace_context.GENAI_SEMCONV_OPT_IN).
    "OTEL_SEMCONV_STABILITY_OPT_IN": "gen_ai_latest_experimental,gen_ai_unredacted_attributes=",
}
PINNED_FROM = re.compile(r"^FROM --platform=linux/arm64 \S+:[\w.\-]+@sha256:[0-9a-f]{64}( AS \w+)?$")


def dockerfile(name: str) -> list[str]:
    text = (AGENTS_DIR / name / "Dockerfile").read_text(encoding="utf-8")
    joined = re.sub(r"\\\n\s*", " ", text)  # join continuation lines
    return [line.strip() for line in joined.splitlines() if line.strip() and not line.startswith("#")]


@pytest.fixture(params=sorted(AGENTS))
def agent(request):
    return request.param


def test_dockerfile_is_multi_stage_arm64_with_pinned_bases(agent):
    froms = [line for line in dockerfile(agent) if line.startswith("FROM ")]
    assert len(froms) >= 3, "uv stage, builder stage, runtime stage"
    for line in froms:
        assert PINNED_FROM.match(line), f"base image must be pinned by version and digest on linux/arm64: {line}"
        assert ":latest" not in line
    assert froms[-1].endswith("AS runtime")


def test_dockerfile_runs_as_a_non_root_user_with_a_pinned_uid(agent):
    lines = dockerfile(agent)
    users = [line for line in lines if line.startswith("USER ")]
    assert users and users[-1] == "USER 10001:10001"
    assert lines.index(users[-1]) > max(i for i, line in enumerate(lines) if line.startswith("RUN "))


def test_dockerfile_entrypoint_and_otel_environment(agent):
    package, port = AGENTS[agent]
    lines = dockerfile(agent)
    entrypoint = next(line for line in lines if line.startswith("ENTRYPOINT"))
    assert entrypoint == f'ENTRYPOINT ["opentelemetry-instrument", "python", "-m", "{package}.main"]'
    env = " ".join(line for line in lines if line.startswith(("ENV ", "    "))).split()
    pairs = dict(item.split("=", 1) for item in env if re.fullmatch(r"[A-Z_]+=\S+", item))
    for key, value in OTEL_ENV.items():
        assert pairs.get(key) == value, key
    assert f"EXPOSE {port}" in lines


def test_dockerfile_installs_the_pinned_distro_from_the_lock_file(agent):
    text = " ".join(dockerfile(agent))
    assert "uv sync --frozen --no-dev --no-editable" in text and "--extra observability" in text
    pyproject = (AGENTS_DIR / agent / "pyproject.toml").read_text(encoding="utf-8")
    assert 'observability = ["aws-opentelemetry-distro~=0.24.0"]' in pyproject


def test_environment_stays_far_below_the_4kb_runtime_limit(agent):
    env_text = " ".join(line for line in dockerfile(agent) if line.startswith(("ENV ", "    ")))
    assert len(env_text.encode()) < 1024
    assert not re.search(r"(SECRET|TOKEN|PASSWORD|KEY)=", env_text)


def test_no_latest_tag_or_env_file_anywhere():
    for path in AGENTS_DIR.rglob("*"):
        if path.is_file() and ".venv" not in path.parts and path.suffix in {".py", ".toml", ""} and path.name != "test_agents_static.py":
            text = path.read_text(encoding="utf-8", errors="ignore")
            assert not re.search(r"[\w./-]+:latest\b", text), path
    assert not list(AGENTS_DIR.rglob(".env"))


def package_dir(agent: str) -> Path:
    return AGENTS_DIR / agent / "src" / AGENTS[agent][0]


def imports_of(path: Path) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            found.add(node.module.split(".")[0])
    return found


def test_agents_do_not_import_each_other(agent):
    others = {pkg for name, (pkg, _) in AGENTS.items() if name != agent}
    for path in package_dir(agent).rglob("*.py"):
        assert not (imports_of(path) & others), f"{path} imports another agent"


def test_agent_tool_sets_are_disjoint():
    from action_executor_a2a.definition import DEFINITION as a
    from memory_forensics_a2a.definition import DEFINITION as m
    from policy_auditor_a2a.definition import DEFINITION as p
    from triage_a2a.definition import DEFINITION as t

    sets = [t.gateway_tools, p.gateway_tools, m.gateway_tools, a.gateway_tools]
    for i, left in enumerate(sets):
        for right in sets[i + 1:]:
            assert not (left & right)


def test_no_agent_calls_memory_data_plane_apis_directly(agent):
    for path in package_dir(agent).rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        for call in ("create_event", "retrieve_memory_records", "list_memory_records", "batch_create_memory_records"):
            assert call not in text, f"{path}: direct memory API {call}"


def test_agents_use_the_gateway_client_for_every_tool_call():
    for agent in ("triage-a2a", "policy-auditor-a2a", "memory-forensics-a2a", "action-executor-a2a"):
        for path in package_dir(agent).rglob("*.py"):
            text = path.read_text(encoding="utf-8")
            assert "requests." not in text and "urllib" not in text and "httpx" not in text, path
            assert "mcp.client" not in text and "streamablehttp_client" not in text, path


def test_no_specialist_calls_bedrock_guardrails_directly():
    """Guardrail checks run behind the Gateway (policy-auditor___check_claim_compliance), never in an agent."""
    for agent in ("triage-a2a", "policy-auditor-a2a", "memory-forensics-a2a", "action-executor-a2a"):
        for path in package_dir(agent).rglob("*.py"):
            text = path.read_text(encoding="utf-8")
            assert "apply_guardrail" not in text and '"bedrock-runtime"' not in text, path


def test_supervisor_has_the_ping_and_invocation_contract():
    source = (package_dir("supervisor-agui") / "app.py").read_text(encoding="utf-8")
    assert '@app.post("/invocations")' in source and '@app.get("/ping")' in source
    assert "time_of_last_update" not in source, "the app must not touch the timestamp; PingState owns it"
    assert 'FastAPI(telemetry={"auto_configure": False}' in source


def test_main_modules_bind_the_documented_ports():
    assert "PORT = 8080" in (package_dir("supervisor-agui") / "main.py").read_text(encoding="utf-8")
    assert "PORT = 9000" in (
        AGENTS_DIR.parent / "packages" / "strands-agentcore-shield" / "src" / "strands_agentcore_shield" / "specialist_runtime.py"
    ).read_text(encoding="utf-8")


def test_the_image_semconv_pin_is_the_sdk_constant():
    from strands_agentcore_shield.trace_context import GENAI_SEMCONV_OPT_IN, SEMCONV_ENV

    assert OTEL_ENV[SEMCONV_ENV] == GENAI_SEMCONV_OPT_IN


@pytest.mark.parametrize("path", [
    AGENTS_DIR / "supervisor-agui" / "src" / "supervisor_agui" / "main.py",
    AGENTS_DIR.parent / "packages" / "strands-agentcore-shield" / "src" / "strands_agentcore_shield" / "specialist_runtime.py",
])
def test_each_entry_point_turns_redaction_on_before_it_builds_an_agent(path):
    """``main`` / ``run_specialist`` call ensure_genai_redaction() before the deferred build creates the Agent."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    entry = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name in ("main", "run_specialist"))
    calls = [n.value.func.id for n in entry.body if isinstance(n, ast.Expr) and isinstance(n.value, ast.Call) and isinstance(n.value.func, ast.Name)]
    assert "ensure_genai_redaction" in calls[:2], calls
