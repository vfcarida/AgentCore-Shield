#!/usr/bin/env python3
"""Check that every artifact and parameter of control-library/catalog.yaml is mapped in both IaC stacks.

    uv run python infra/terraform/verify_parity.py                 # both stacks (exit 1 on any gap)
    uv run python infra/terraform/verify_parity.py --stack terraform
    uv run python infra/terraform/verify_parity.py --json

What counts as "mapped":

* Terraform: the artifact id is listed in an ``artifact_ids`` (or ``policy_artifact_ids`` default)
  of a module under ``infra/terraform/modules/``, that module declares the resource type the
  artifact's kind needs, and the root module instantiates it. Every catalog parameter is passed
  in some ``params = { ... }`` map.
* CDK: a TypeScript file under ``infra/cdk/`` (outside node_modules and cdk.out) names the artifact
  id and the project uses the L1 construct for its kind. ``scripts/tests/test_cdk_parity.py``
  checks the synthesized CDK templates further.

It also checks the invariants of .kiro/steering/10-iac-parity-cdk-tf.md that Terraform can show in
code (provider versions, Runtime ``platform_version``/``max_lifetime``, no plain OAuth secrets,
no ``:latest``), and that ``modules/registry-obs/personas.json`` equals the persona actions in
``scripts/registry_governance.py``.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]

# Resource types (Terraform) and L1 constructs (CDK) per catalog kind and API target.
TF_TYPES: dict[tuple[str, str], tuple[str, ...]] = {
    ("policy", "definition.cedar"): ("aws_bedrockagentcore_policy",),
    ("policy", "definition.policy"): ("awscc_bedrockagentcore_policy",),
    ("guardrail-config", "bedrock.CreateGuardrail"): ("aws_bedrock_guardrail", "awscc_bedrock_guardrail"),
    ("automated-reasoning", "bedrock.AutomatedReasoningPolicy"): ("awscc_bedrock_automated_reasoning_policy",),
    ("resource-policy", "bedrock-agentcore.MemoryResourcePolicy"): ("aws_bedrockagentcore_resource_policy",),
    ("scp", "organizations.ServiceControlPolicy"): ("aws_organizations_policy",),
    ("workflow", "states.StateMachine"): ("aws_sfn_state_machine",),
}
CDK_CONSTRUCTS: dict[tuple[str, str], tuple[str, ...]] = {
    ("policy", "definition.cedar"): ("CfnPolicy",),
    ("policy", "definition.policy"): ("CfnPolicy",),
    ("guardrail-config", "bedrock.CreateGuardrail"): ("CfnGuardrail",),
    ("automated-reasoning", "bedrock.AutomatedReasoningPolicy"): ("CfnAutomatedReasoningPolicy",),
    ("resource-policy", "bedrock-agentcore.MemoryResourcePolicy"): ("CfnResourcePolicy",),
    ("scp", "organizations.ServiceControlPolicy"): ("CfnPolicy",),
    ("workflow", "states.StateMachine"): ("CfnStateMachine",),
}

ARTIFACT_LIST = re.compile(
    r'(?:\bartifact_ids\s*=|variable\s+"policy_artifact_ids"\s*\{.*?\bdefault\s*=)\s*\[(.*?)\]', re.DOTALL
)
QUOTED = re.compile(r'"([^"]+)"')
PARAMS_BLOCK = re.compile(r"\bparams\s*=\s*\{(.*?)\}", re.DOTALL)
PARAM_KEY = re.compile(r"^\s*([a-z][a-z0-9_]*)\s*=", re.MULTILINE)
RESOURCE = re.compile(r'^\s*resource\s+"([a-z0-9_]+)"\s+"[A-Za-z0-9_-]+"\s*\{', re.MULTILINE)
MODULE_SOURCE = re.compile(r'source\s*=\s*"\./modules/([A-Za-z0-9_-]+)"')
SKIP_DIRS = {".terraform", "node_modules", "cdk.out", "fixtures"}


@dataclass
class Report:
    rows: list[dict] = field(default_factory=list)
    issues: list[str] = field(default_factory=list)

    def fail(self, message: str) -> None:
        self.issues.append(message)


def _files(root: Path, suffixes: tuple[str, ...]) -> list[Path]:
    if not root.is_dir():
        return []
    return sorted(
        p for p in root.rglob("*")
        if p.is_file() and p.suffix in suffixes and not (set(p.relative_to(root).parts) & SKIP_DIRS)
        and not p.name.endswith(".d.ts")
    )


def _strip_hcl_comments(text: str) -> str:
    return re.sub(r"(?m)^\s*(#|//).*$", "", text)


def block_body(text: str, start: int) -> str:
    """Return the body of the block whose opening brace is at or after ``start`` (brace counting)."""
    open_at = text.index("{", start)
    depth = 0
    for i in range(open_at, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[open_at + 1 : i]
    raise ValueError("unbalanced braces")


def load_catalog(repo: Path) -> dict:
    return yaml.safe_load((repo / "control-library" / "catalog.yaml").read_text(encoding="utf-8")) or {}


# ---------------------------------------------------------------------------------- Terraform


def terraform_mapping(repo: Path, catalog: dict, report: Report) -> dict[str, str]:
    """Return artifact id -> module that maps it, and record gaps in ``report``."""
    tf_root = repo / "infra" / "terraform"
    modules_dir = tf_root / "modules"
    root_text = "\n".join(_strip_hcl_comments(p.read_text(encoding="utf-8")) for p in tf_root.glob("*.tf"))
    instantiated = set(MODULE_SOURCE.findall(root_text))

    module_text: dict[str, str] = {}
    for path in _files(modules_dir, (".tf",)):
        if "tests" in path.relative_to(modules_dir).parts:
            continue
        top = path.relative_to(modules_dir).parts[0]
        module_text[top] = module_text.get(top, "") + "\n" + _strip_hcl_comments(path.read_text(encoding="utf-8"))

    referenced: dict[str, set[str]] = {}
    params_passed: set[str] = set()
    for name, text in module_text.items():
        for match in ARTIFACT_LIST.finditer(text):
            for art_id in QUOTED.findall(match.group(1)):
                referenced.setdefault(art_id, set()).add(name)
        for block in PARAMS_BLOCK.finditer(text):
            params_passed.update(PARAM_KEY.findall(block.group(1)))

    mapped: dict[str, str] = {}
    for art in catalog.get("artifacts") or []:
        key = (art["kind"], art["api_target"])
        wanted = TF_TYPES.get(key)
        mods = sorted(referenced.get(art["id"], set()))
        status, where = "missing", ""
        if wanted is None:
            report.fail(f"terraform: no resource type is defined for kind {key} ({art['id']})")
        elif not mods:
            report.fail(f"terraform: artifact {art['id']} is not rendered by any module")
        else:
            for mod in mods:
                types = set(RESOURCE.findall(module_text[mod]))
                if not types & set(wanted):
                    report.fail(f"terraform: module {mod} renders {art['id']} but declares none of {wanted}")
                elif mod not in instantiated and not _instantiated_via(mod, module_text, instantiated):
                    report.fail(f"terraform: module {mod} maps {art['id']} but the root module never uses it")
                else:
                    status, where = "ok", f"modules/{mod} ({', '.join(sorted(types & set(wanted)))})"
                    mapped[art["id"]] = mod
        report.rows.append({"stack": "terraform", "artifact": art["id"], "status": status, "where": where})

    for param in sorted((catalog.get("parameters") or {}).keys()):
        ok = param in params_passed
        if not ok:
            report.fail(f"terraform: catalog parameter {param} is never passed to the renderer")
        report.rows.append({"stack": "terraform", "parameter": param, "status": "ok" if ok else "missing"})
    return mapped


def _instantiated_via(module: str, module_text: dict[str, str], instantiated: set[str]) -> bool:
    """True when a module the root uses calls ``module`` through ``../<module>``."""
    pattern = f'source = "../{module}"'
    return any(pattern in re.sub(r"\s+", " ", text) for name, text in module_text.items() if name in instantiated)


def terraform_invariants(repo: Path, report: Report) -> None:
    tf_root = repo / "infra" / "terraform"
    versions = (tf_root / "versions.tf").read_text(encoding="utf-8")
    if not re.search(r'source\s*=\s*"hashicorp/aws"\s*\n\s*version\s*=\s*">=\s*6\.68\.0"', versions):
        report.fail('terraform: root versions.tf must require hashicorp/aws ">= 6.68.0"')
    if '"hashicorp/awscc"' not in versions:
        report.fail("terraform: root versions.tf must require hashicorp/awscc (definition.policy, hashicorp/aws#48648)")

    texts = {p: _strip_hcl_comments(p.read_text(encoding="utf-8")) for p in _files(tf_root, (".tf",)) if "tests" not in p.parts}
    runtimes = 0
    for path, text in texts.items():
        for match in re.finditer(r'resource\s+"aws_bedrockagentcore_agent_runtime"\s+"[^"]+"', text):
            runtimes += 1
            body = block_body(text, match.end())
            if not re.search(r'\bplatform_version\s*=\s*"V2"', body):
                report.fail(f"terraform: {path.name}: an agent runtime does not set platform_version = \"V2\"")
            if "max_lifetime" not in body:
                report.fail(f"terraform: {path.name}: an agent runtime does not set max_lifetime")
        for match in re.finditer(r'variable\s+"max_lifetime_seconds"', text):
            body = block_body(text, match.end())
            if not re.search(r"\bdefault\s*=\s*28800\b", body):
                report.fail(f"terraform: {path.name}: max_lifetime_seconds must default to 28800")
        for match in re.finditer(r'resource\s+"aws_bedrockagentcore_policy"\s+"[^"]+"', text):
            if re.search(r"\bpolicy\s*\{", block_body(text, match.end())):
                report.fail(f"terraform: {path.name}: definition.policy must use awscc_bedrockagentcore_policy")
        if re.search(r"\bclient_secret\s*=", text):
            report.fail(f"terraform: {path.name}: OAuth client secrets must use client_secret_wo or client_secret_source = \"EXTERNAL\"")
    if runtimes == 0:
        report.fail("terraform: no aws_bedrockagentcore_agent_runtime resource found")

    # An image reference such as <registry>/<repository>:latest (validation code that rejects
    # ":latest" does not match, because it has no repository path before the tag).
    latest_image = re.compile(r"[A-Za-z0-9.-]+/[A-Za-z0-9._/-]+:latest\b")
    for path in _files(tf_root, (".tf", ".tfvars", ".example", ".hcl")):
        if "tests" not in path.parts and latest_image.search(path.read_text(encoding="utf-8")):
            report.fail(f"terraform: {path.relative_to(repo)} references a :latest image")


def persona_parity(repo: Path, report: Report) -> None:
    personas_file = repo / "infra" / "terraform" / "modules" / "registry-obs" / "personas.json"
    script = repo / "scripts" / "registry_governance.py"
    if not personas_file.is_file() or not script.is_file():
        report.fail("terraform: personas.json or scripts/registry_governance.py is missing")
        return
    spec = importlib.util.spec_from_file_location("registry_governance", script)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    personas = json.loads(personas_file.read_text(encoding="utf-8"))["personas"]
    for persona in module.PERSONAS:
        tf = personas.get(persona)
        if tf is None:
            report.fail(f"terraform: persona {persona} is missing from personas.json")
            continue
        if list(tf["allow"]) != list(module._ACTIONS[persona]) or list(tf["deny"]) != list(module._DENIED[persona]):
            report.fail(f"terraform: persona {persona} actions differ from scripts/registry_governance.py")


# ---------------------------------------------------------------------------------------- CDK


def cdk_mapping(repo: Path, catalog: dict, report: Report) -> None:
    cdk_root = repo / "infra" / "cdk"
    sources = {p: p.read_text(encoding="utf-8") for p in _files(cdk_root, (".ts",))}
    if not sources:
        report.fail("cdk: infra/cdk has no TypeScript sources; nothing in the catalog is mapped")
    project = "\n".join(sources.values())
    for art in catalog.get("artifacts") or []:
        key = (art["kind"], art["api_target"])
        constructs = CDK_CONSTRUCTS.get(key, ())
        files = [p for p, text in sources.items() if f'"{art["id"]}"' in text or f"'{art['id']}'" in text]
        status, where = "missing", ""
        if not files:
            if sources:
                report.fail(f"cdk: artifact {art['id']} is not referenced")
        elif not any(c in project for c in constructs):
            report.fail(f"cdk: artifact {art['id']} is referenced but none of {constructs} is used")
        else:
            status, where = "ok", ", ".join(str(p.relative_to(repo)) for p in files)
        report.rows.append({"stack": "cdk", "artifact": art["id"], "status": status, "where": where})
    for param in sorted((catalog.get("parameters") or {}).keys()):
        ok = any(param in text for text in sources.values())
        if sources and not ok:
            report.fail(f"cdk: catalog parameter {param} is never passed")
        report.rows.append({"stack": "cdk", "parameter": param, "status": "ok" if ok else "missing"})
    if "manageDeliveryResourcePolicy" in project and not re.search(r"manageDeliveryResourcePolicy\s*:\s*false", project):
        report.fail("cdk: manageDeliveryResourcePolicy must be false (steering 10-iac-parity-cdk-tf)")


# --------------------------------------------------------------------------------------- main


def run(repo: Path, stack: str) -> Report:
    report = Report()
    catalog = load_catalog(repo)
    if stack in ("both", "terraform"):
        terraform_mapping(repo, catalog, report)
        terraform_invariants(repo, report)
        persona_parity(repo, report)
    if stack in ("both", "cdk"):
        cdk_mapping(repo, catalog, report)
    return report


def _print(report: Report) -> None:
    for stack in ("terraform", "cdk"):
        rows = [r for r in report.rows if r["stack"] == stack]
        if not rows:
            continue
        print(f"\n{stack}")
        for r in rows:
            label = r.get("artifact") or f"<<{r['parameter']}>>"
            print(f"  {'OK ' if r['status'] == 'ok' else 'GAP'}  {label:40} {r.get('where', '')}")
    if report.issues:
        print(f"\n{len(report.issues)} issue(s):")
        for issue in report.issues:
            print(f"  - {issue}")
    else:
        print("\nparity: every catalog artifact and parameter is mapped")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--stack", choices=("both", "terraform", "cdk"), default="both")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument("--repo", type=Path, default=REPO, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    report = run(args.repo, args.stack)
    if args.json:
        print(json.dumps({"rows": report.rows, "issues": report.issues}, indent=2))
    else:
        _print(report)
    return 1 if report.issues else 0


if __name__ == "__main__":
    sys.exit(main())
