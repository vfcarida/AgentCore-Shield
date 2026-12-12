#!/usr/bin/env python3
"""Validate the AgentCore Shield power against Agent Plugins v1.0.0 and the project rules.

    uv run python scripts/validate_power_schema.py [--power DIR] [--marketplace FILE] [--no-run-scripts] [--json]

Checks, in order:
  1. plugin.json: the closed manifest schema (no unknown keys), name rules, project values.
  2. mcp.json: the closed MCP schema, stdio only, single-token commands, no `${VAR}` secrets,
     pinned versions, the expected tool groups and endpoint.
  3. Layout: dev.kiro/ steering only, no root steering/, no custom agents, no symlinks.
  4. Skills: Agent Skills frontmatter, required script and reference files, shebang, executable
     bit, standard-library-only imports, and that each script starts (`--help`).
  5. The Codex-style marketplace manifest points at the power.

The two official JSON Schemas are vendored in scripts/agent-plugins-schemas/1.0.0/ and checked
with `jsonschema` when it is installed. The built-in checks also run without it.
Exit code 0 when there are no errors, 1 otherwise, 2 when the power directory is missing.
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import re
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[1]
DEFAULT_POWER = REPO / "power" / "agentcore-shield-power"
DEFAULT_MARKETPLACE = REPO / ".agents" / "plugins" / "marketplace.json"
SCHEMA_DIR = Path(__file__).resolve().parent / "agent-plugins-schemas" / "1.0.0"

PLUGIN_SCHEMA_ID = "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json"
MCP_SCHEMA_ID = "https://agent-plugins.org/schemas/1.0.0/mcp.schema.json"
MANIFEST_KEYS = {"$schema", "name", "version", "description", "author", "homepage", "repository", "license", "keywords", "extensions"}
AUTHOR_KEYS = {"name", "email", "url"}
NAME_RE = re.compile(r"^(?!.*(?:--|\.\.))[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$")
STDIO_KEYS = {"type", "command", "args", "env", "cwd"}
PLACEHOLDER = re.compile(r"\$\{([^}]*)\}")
ALLOWED_PLACEHOLDERS = {"PLUGIN_ROOT", "PLUGIN_DATA"}
RESERVED_ENV = {"PLUGIN_ROOT", "PLUGIN_DATA"}
SECRET_NAME = re.compile(r"(?i)secret|token|passw(?:or)?d|credential|api[_-]?key|access[_-]?key|private[_-]?key")
SECRET_VALUE = re.compile(r"AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|eyJ[A-Za-z0-9_-]{10,}\.|-----BEGIN [A-Z ]*PRIVATE KEY-----")
SKILL_NAME_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
SKILL_KEYS = {"name", "description", "license", "compatibility", "metadata", "allowed-tools"}
PIN_UVX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*==\d+(?:\.\d+)*(?:[A-Za-z0-9.+-]*)$")

EXPECTED_KEYWORDS = ["agentcore", "bedrock-agentcore", "strands", "owasp-agentic", "mcp-security", "cedar-policy", "dogwood", "memory-poisoning", "a2a-security", "ag-ui", "zero-trust-agents"]
EXPECTED_SERVERS = ("awslabs.amazon-bedrock-agentcore-mcp-server", "mcp-proxy-for-aws")
EXPECTED_TOOL_GROUPS = {"runtime", "gateway", "memory", "identity", "policy"}
EXPECTED_ENDPOINT = "https://aws-mcp.us-east-1.api.aws/mcp"
EXPECTED_SKILLS = {
    "owasp-agentic-audit": ("scripts/scan_owasp_gaps.py", "references/owasp-2026-checklist.md"),
    "cedar-dogwood-authoring": ("scripts/validate_cedar_schema.py", "references/dogwood-patterns.md"),
    "memory-poisoning-hardening": ("scripts/check_memory_isolation.py", "references/titan-v2-thresholds.md"),
}
ROOT_ALLOWED = {"plugin.json", "mcp.json", "skills", "dev.kiro", "LICENSE", "CHANGELOG.md", "README.md"}
CLIENT_MANIFEST_DIRS = (".claude-plugin", ".cursor-plugin", ".codex-plugin")


@dataclass(frozen=True)
class Issue:
    level: str  # error | warning
    code: str
    where: str
    message: str


class Report:
    def __init__(self) -> None:
        self.issues: list[Issue] = []

    def error(self, code: str, where: str, message: str) -> None:
        self.issues.append(Issue("error", code, where, message))

    def warn(self, code: str, where: str, message: str) -> None:
        self.issues.append(Issue("warning", code, where, message))

    @property
    def errors(self) -> list[Issue]:
        return [i for i in self.issues if i.level == "error"]


def load_json(path: Path, report: Report, code: str) -> Any | None:
    if not path.is_file():
        report.error(code, path.name, "file is missing or not a regular file")
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        report.error(code, path.name, f"not valid JSON: {exc}")
        return None


def official_schema_check(data: Any, schema_file: str, where: str, report: Report) -> bool:
    """Validate against the vendored official schema. Returns False if jsonschema is missing."""
    try:
        from jsonschema import Draft202012Validator
    except ImportError:
        return False
    schema = json.loads((SCHEMA_DIR / schema_file).read_text(encoding="utf-8"))
    for err in sorted(Draft202012Validator(schema).iter_errors(data), key=lambda e: list(map(str, e.path))):
        path = "/".join(map(str, err.absolute_path)) or "(root)"
        report.error("official-schema", where, f"{path}: {err.message[:200]}")
    return True


# ---- plugin.json ---------------------------------------------------------------------------------

def check_manifest(power: Path, report: Report) -> dict[str, Any] | None:
    data = load_json(power / "plugin.json", report, "plugin-json")
    if data is None:
        return None
    where = "plugin.json"
    if not isinstance(data, dict):
        report.error("plugin-json", where, "top level must be an object")
        return None
    for key in sorted(set(data) - MANIFEST_KEYS):
        report.error("unknown-key", where, f"unknown top-level key `{key}` (the manifest schema is closed)")
    if data.get("$schema") != PLUGIN_SCHEMA_ID:
        report.error("schema-id", where, f"`$schema` must be {PLUGIN_SCHEMA_ID}")
    name = data.get("name")
    if not isinstance(name, str) or not 1 <= len(name) <= 64 or not NAME_RE.match(name):
        report.error("name", where, f"`name` {name!r} must be 1-64 chars of a-z, 0-9, '-', '.', start and end alphanumeric, no '--' or '..'")
    for key in ("version", "description", "homepage", "repository", "license"):
        if key in data and not isinstance(data[key], str):
            report.error("type", where, f"`{key}` must be a string")
    author = data.get("author")
    if author is not None:
        if not isinstance(author, dict):
            report.error("type", where, "`author` must be an object")
        else:
            for key in sorted(set(author) - AUTHOR_KEYS):
                report.error("unknown-key", where, f"unknown key `author.{key}`")
            for key, value in author.items():
                if not isinstance(value, str):
                    report.error("type", where, f"`author.{key}` must be a string")
    keywords = data.get("keywords")
    if keywords is not None and (not isinstance(keywords, list) or not all(isinstance(k, str) for k in keywords)):
        report.error("type", where, "`keywords` must be an array of strings")
    ext = data.get("extensions")
    if ext is not None and (not isinstance(ext, dict) or not all(isinstance(v, dict) for v in ext.values())):
        report.error("type", where, "`extensions` must be an object of objects")
    # project values
    if data.get("name") != "agentcore-shield":
        report.error("project", where, "`name` must be `agentcore-shield`")
    if data.get("version") != "1.0.0":
        report.error("project", where, "`version` must be `1.0.0`")
    if data.get("license") != "Apache-2.0":
        report.error("project", where, "`license` must be `Apache-2.0`")
    if isinstance(keywords, list):
        missing = [k for k in EXPECTED_KEYWORDS if k not in keywords]
        if missing:
            report.error("keywords", where, f"missing keywords: {', '.join(missing)}")
        if len(set(keywords)) != len(keywords):
            report.error("keywords", where, "duplicate keywords")
    else:
        report.error("keywords", where, "`keywords` is required for discovery")
    official_schema_check(data, "plugin.schema.json", where, report)
    return data


# ---- mcp.json ------------------------------------------------------------------------------------

def strings_of(server: dict[str, Any]) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    out += [(f"args[{i}]", a) for i, a in enumerate(server.get("args", [])) if isinstance(a, str)]
    out += [(f"env.{k}", v) for k, v in (server.get("env") or {}).items() if isinstance(v, str)]
    if isinstance(server.get("cwd"), str):
        out.append(("cwd", server["cwd"]))
    return out


def check_server(name: str, server: Any, power: Path, report: Report) -> None:
    where = f"mcp.json:{name}"
    if not isinstance(server, dict):
        report.error("mcp-server", where, "server entry must be an object")
        return
    kind = server.get("type")
    if kind == "sse":
        report.error("transport", where, "`sse` is the deprecated HTTP+SSE transport; use `stdio`")
        return
    if kind != "stdio":
        report.error("transport", where, f"`type` must be `stdio` (got {kind!r}); this power allows stdio only")
        return
    for key in sorted(set(server) - STDIO_KEYS):
        report.error("unknown-key", where, f"unknown key `{key}` for a stdio server")
    command = server.get("command")
    if not isinstance(command, str) or not command:
        report.error("command", where, "`command` must be a non-empty string")
    else:
        if re.search(r"\s", command):
            report.error("command", where, f"`command` must be one executable token, not a shell string: {command!r}")
        if "${" in command:
            report.error("command", where, "placeholders are not expanded in `command`")
        if "/" in command or "\\" in command:
            if not command.startswith("./"):
                report.error("command", where, "a path `command` must be plugin-relative and start with `./`")
            else:
                target = (power / command).resolve()
                if not target.is_relative_to(power.resolve()) or not target.exists():
                    report.error("command", where, f"`{command}` does not exist inside the plugin")
    args = server.get("args", [])
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        report.error("args", where, "`args` must be an array of strings")
        args = []
    env = server.get("env", {})
    if not isinstance(env, dict) or not all(isinstance(v, str) for v in env.values()):
        report.error("env", where, "`env` must be an object of strings")
        env = {}
    for key in env:
        if key in RESERVED_ENV:
            report.error("env", where, f"`env.{key}` is reserved; the client sets it")
    cwd = server.get("cwd")
    if cwd is not None and not (isinstance(cwd, str) and re.match(r"^(?:\./|\$\{PLUGIN_ROOT\}(?:/|$)|\$\{PLUGIN_DATA\}(?:/|$))", cwd)):
        report.error("cwd", where, "`cwd` must start with `./`, `${PLUGIN_ROOT}`, or `${PLUGIN_DATA}`")
    for label, value in strings_of(server):
        for ph in PLACEHOLDER.findall(value):
            if ph not in ALLOWED_PLACEHOLDERS:
                report.error("placeholder", where, f"{label} contains `${{{ph}}}`. Only PLUGIN_ROOT and PLUGIN_DATA are expanded; any other placeholder reaches the server as literal text, and a plugin must not carry secrets in `env`.")
        if SECRET_VALUE.search(value):
            report.error("secret", where, f"{label} looks like a credential")
    for key, value in env.items():
        if SECRET_NAME.search(key) and value:
            report.error("secret", where, f"`env.{key}` is secret-named and has a value. Configure credentials in the client or the AWS credential chain instead.")
    # pinned version for uvx
    if command == "uvx":
        pkg = next((a for a in args if not a.startswith("-")), "")
        if not PIN_UVX.match(pkg):
            report.error("pin", where, f"uvx package `{pkg}` must be pinned with `==<version>` (no @latest, no range)")
    if command == "npx":
        pkg = next((a for a in args if not a.startswith("-")), "")
        if not re.search(r"@\d+\.\d+\.\d+", pkg):
            report.error("pin", where, f"npx package `{pkg}` must be pinned to an exact version")
    if any(a in ("latest", "@latest") or a.endswith("@latest") for a in args):
        report.error("pin", where, "`latest` is not a pin")


def check_mcp(power: Path, report: Report, manifest: dict[str, Any] | None) -> None:
    data = load_json(power / "mcp.json", report, "mcp-json")
    if data is None:
        return
    where = "mcp.json"
    if not isinstance(data, dict):
        report.error("mcp-json", where, "top level must be an object")
        return
    for key in sorted(set(data) - {"$schema", "mcpServers"}):
        report.error("unknown-key", where, f"unknown top-level key `{key}`")
    if data.get("$schema") != MCP_SCHEMA_ID:
        report.error("schema-id", where, f"`$schema` must be {MCP_SCHEMA_ID}")
    if manifest and manifest.get("$schema", "").split("/schemas/")[-1].split("/")[0] != (data.get("$schema") or "").split("/schemas/")[-1].split("/")[0]:
        report.error("schema-version", where, "mcp.json targets a different Agent Plugins version than plugin.json")
    servers = data.get("mcpServers")
    if not isinstance(servers, dict):
        report.error("mcp-json", where, "`mcpServers` must be an object")
        return
    for name, server in servers.items():
        check_server(name, server, power, report)
    if set(servers) != set(EXPECTED_SERVERS):
        report.error("servers", where, f"expected exactly {sorted(EXPECTED_SERVERS)}, found {sorted(servers)}")
    agentcore = servers.get(EXPECTED_SERVERS[0])
    if isinstance(agentcore, dict):
        groups = (agentcore.get("env") or {}).get("AGENTCORE_ENABLE_TOOLS")
        found = {g.strip() for g in groups.split(",")} if isinstance(groups, str) else set()
        if found != EXPECTED_TOOL_GROUPS:
            report.error("tool-groups", f"{where}:{EXPECTED_SERVERS[0]}", f"AGENTCORE_ENABLE_TOOLS must be {','.join(sorted(EXPECTED_TOOL_GROUPS))} (found {groups!r})")
    proxy = servers.get(EXPECTED_SERVERS[1])
    if isinstance(proxy, dict):
        pargs = proxy.get("args") or []
        if EXPECTED_ENDPOINT not in pargs:
            report.error("endpoint", f"{where}:{EXPECTED_SERVERS[1]}", f"args must include {EXPECTED_ENDPOINT}")
        if "--skip-auth" in pargs:
            report.error("sigv4", f"{where}:{EXPECTED_SERVERS[1]}", "`--skip-auth` turns SigV4 signing off")
        for a in pargs:
            if a.startswith("http://"):
                report.error("endpoint", f"{where}:{EXPECTED_SERVERS[1]}", "endpoint must use https")
    official_schema_check(data, "mcp.schema.json", where, report)


# ---- layout --------------------------------------------------------------------------------------

def check_layout(power: Path, report: Report) -> None:
    root = power.resolve()
    for path in sorted(power.rglob("*")):
        if path.is_symlink():
            report.error("symlink", path.relative_to(power).as_posix(), "symlinks are not allowed in the package")
        elif not path.resolve().is_relative_to(root):
            report.error("containment", path.relative_to(power).as_posix(), "resolves outside the plugin root")
    for child in sorted(power.iterdir()):
        name = child.name
        if name.startswith(".") and name not in CLIENT_MANIFEST_DIRS and name != ".kiro":
            continue  # dotfiles such as .gitkeep
        if name == "steering":
            report.error("root-steering", name, "a root `steering/` is ignored by Kiro when plugin.json exists. Put steering in dev.kiro/steering/.")
        elif name in ("agents", ".kiro") or name.endswith(".agent.json"):
            report.error("custom-agent", name, "custom agents do not belong inside the Power")
        elif name in CLIENT_MANIFEST_DIRS:
            report.error("client-manifest", name, "client-specific manifests are not part of this package; plugin.json is the only manifest")
        elif name not in ROOT_ALLOWED and not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+){1,}", name):
            report.warn("unexpected", name, "not a standard Agent Plugins location")
    kiro = power / "dev.kiro"
    if not kiro.is_dir():
        report.error("dev-kiro", "dev.kiro", "directory is missing")
        return
    steering = sorted((kiro / "steering").glob("*.md")) if (kiro / "steering").is_dir() else []
    if not steering:
        report.error("steering", "dev.kiro/steering", "needs at least one .md steering file")
    for f in steering:
        if not f.read_text(encoding="utf-8").strip():
            report.error("steering", f.relative_to(power).as_posix(), "steering file is empty")
    if not (kiro / "INSTRUCTIONS.md").is_file():
        report.warn("instructions", "dev.kiro/INSTRUCTIONS.md", "missing; Kiro shows it as the power overview")
    for child in kiro.iterdir():
        if child.name not in ("INSTRUCTIONS.md", "steering"):
            report.error("dev-kiro", f"dev.kiro/{child.name}", "only INSTRUCTIONS.md and steering/ belong here (no custom agents or hooks)")
    if (kiro / "steering").is_dir():
        for child in (kiro / "steering").iterdir():
            if child.suffix != ".md":
                report.error("steering", f"dev.kiro/steering/{child.name}", "steering holds .md files only")


# ---- skills --------------------------------------------------------------------------------------

def parse_frontmatter(text: str) -> tuple[dict[str, Any] | None, str, str | None]:
    if not text.startswith("---\n") and not text.startswith("---\r\n"):
        return None, text, "SKILL.md must start with `---` YAML frontmatter"
    parts = re.split(r"^---\s*$", text, maxsplit=2, flags=re.MULTILINE)
    if len(parts) < 3:
        return None, text, "frontmatter is not closed with `---`"
    try:
        import yaml
    except ImportError:
        return None, text, "PyYAML is needed to read frontmatter (`uv sync`)"
    try:
        meta = yaml.safe_load(parts[1])
    except yaml.YAMLError as exc:
        return None, text, f"frontmatter is not valid YAML: {str(exc).splitlines()[0]}"
    if not isinstance(meta, dict):
        return None, text, "frontmatter must be a mapping"
    return meta, parts[2], None


def git_mode(path: Path) -> str | None:
    try:
        out = subprocess.run(["git", "ls-files", "-s", "--", str(path)], cwd=REPO, capture_output=True, text=True, timeout=20, check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    return out.split()[0] if out.strip() else None


def is_executable(path: Path) -> tuple[bool, str]:
    if os.name != "nt":
        return bool(path.stat().st_mode & 0o111), "file mode"
    mode = git_mode(path)
    if mode is None:
        return False, "not tracked by git, so the executable bit cannot be recorded (run `git add --chmod=+x <file>`)"
    return mode == "100755", f"git index mode {mode}"


def check_script(skill_dir: Path, rel: str, report: Report, run: bool) -> None:
    path = skill_dir / rel
    where = f"skills/{skill_dir.name}/{rel}"
    if not path.is_file():
        report.error("script", where, "required script is missing")
        return
    text = path.read_text(encoding="utf-8")
    if not text.startswith("#!/usr/bin/env python3\n"):
        report.error("shebang", where, "first line must be `#!/usr/bin/env python3`")
    ok, how = is_executable(path)
    if not ok:
        report.error("executable", where, f"not executable ({how})")
    try:
        tree = ast.parse(text)
    except SyntaxError as exc:
        report.error("syntax", where, f"does not parse: {exc}")
        return
    stdlib = set(sys.stdlib_module_names)
    for node in ast.walk(tree):
        names = [a.name.split(".")[0] for a in node.names] if isinstance(node, ast.Import) else [node.module.split(".")[0]] if isinstance(node, ast.ImportFrom) and node.module and node.level == 0 else []
        for n in names:
            if n not in stdlib:
                report.error("imports", where, f"imports `{n}`, which is not in the standard library; skill scripts must run without an install step")
    if 'if __name__ == "__main__"' not in text:
        report.error("entry", where, "missing a `__main__` guard")
    if run:
        try:
            proc = subprocess.run([sys.executable, str(path), "--help"], capture_output=True, text=True, timeout=30, check=False, cwd=skill_dir)
        except subprocess.TimeoutExpired:
            report.error("run", where, "`--help` timed out")
            return
        if proc.returncode != 0 or "usage" not in proc.stdout.lower():
            report.error("run", where, f"`--help` exited {proc.returncode} without a usage message")


def check_skill(skills: Path, name: str, report: Report, run: bool) -> None:
    skill_dir = skills / name
    where = f"skills/{name}/SKILL.md"
    md = skill_dir / "SKILL.md"
    if not md.is_file():
        report.error("skill", where, "SKILL.md is missing")
        return
    meta, body, problem = parse_frontmatter(md.read_text(encoding="utf-8"))
    if problem or meta is None:
        report.error("frontmatter", where, problem or "invalid frontmatter")
        return
    for key in sorted(set(meta) - SKILL_KEYS):
        report.error("frontmatter", where, f"unknown frontmatter field `{key}`")
    n = meta.get("name")
    if not isinstance(n, str) or not n or len(n) > 64 or not SKILL_NAME_RE.match(n):
        report.error("frontmatter", where, f"`name` {n!r} must be 1-64 chars of a-z, 0-9, single hyphens, not starting or ending with a hyphen")
    elif n != name:
        report.error("frontmatter", where, f"`name` {n!r} must equal the directory name {name!r}")
    d = meta.get("description")
    if not isinstance(d, str) or not d.strip():
        report.error("frontmatter", where, "`description` is required and must be non-empty")
    else:
        if len(d) > 1024:
            report.error("frontmatter", where, f"`description` is {len(d)} characters; the limit is 1024")
        if "use when" not in d.lower():
            report.warn("frontmatter", where, "`description` should say when to use the skill (\"Use when ...\")")
    if "compatibility" in meta and not (isinstance(meta["compatibility"], str) and 1 <= len(meta["compatibility"]) <= 500):
        report.error("frontmatter", where, "`compatibility` must be a string of 1-500 characters")
    if "license" in meta and not isinstance(meta["license"], str):
        report.error("frontmatter", where, "`license` must be a string")
    if "metadata" in meta and not (isinstance(meta["metadata"], dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in meta["metadata"].items())):
        report.error("frontmatter", where, "`metadata` must map strings to strings (quote numbers such as \"1.0.0\")")
    lines = body.strip().splitlines()
    if not lines:
        report.error("body", where, "the body is empty")
    if len(lines) + 4 > 500:
        report.error("body", where, "SKILL.md is over 500 lines; move detail into references/")
    script, reference = EXPECTED_SKILLS[name]
    check_script(skill_dir, script, report, run)
    ref = skill_dir / reference
    if not ref.is_file() or not ref.read_text(encoding="utf-8").strip():
        report.error("reference", f"skills/{name}/{reference}", "required reference is missing or empty")
    for link in sorted(set(re.findall(r"\]\(((?:references|scripts)/[^)#\s]+)\)", body)) | set(re.findall(r"`?((?:scripts)/[\w.-]+\.py)", body))):
        if not (skill_dir / link).is_file():
            report.error("link", where, f"`{link}` does not exist")
    for ext in ("scripts", "references"):
        if (skill_dir / ext).is_dir() and not any((skill_dir / ext).iterdir()):
            report.error("empty-dir", f"skills/{name}/{ext}", "directory is empty")


def check_skills(power: Path, report: Report, run: bool) -> None:
    skills = power / "skills"
    if not skills.is_dir():
        report.error("skills", "skills", "directory is missing")
        return
    found = {p.name for p in skills.iterdir() if p.is_dir() and (p / "SKILL.md").exists()}
    other = {p.name for p in skills.iterdir()} - found
    for name in sorted(set(EXPECTED_SKILLS) - found):
        report.error("skills", f"skills/{name}", "expected skill is missing")
    for name in sorted(found - set(EXPECTED_SKILLS)):
        report.error("skills", f"skills/{name}", "unexpected skill (this power ships exactly three)")
    for name in sorted(other):
        report.warn("skills", f"skills/{name}", "entry has no SKILL.md and is ignored by clients")
    for name in sorted(found & set(EXPECTED_SKILLS)):
        check_skill(skills, name, report, run)


# ---- marketplace ---------------------------------------------------------------------------------

def check_marketplace(path: Path, power: Path, report: Report) -> None:
    data = load_json(path, report, "marketplace")
    if data is None:
        return
    where = ".agents/plugins/marketplace.json"
    if not isinstance(data, dict) or not isinstance(data.get("name"), str) or not isinstance(data.get("plugins"), list):
        report.error("marketplace", where, "needs a string `name` and a `plugins` array")
        return
    if not isinstance(data.get("interface"), dict) or not isinstance(data["interface"].get("displayName"), str):
        report.warn("marketplace", where, "`interface.displayName` is missing")
    base = path.parent.parent.parent  # the marketplace root is the directory that holds .agents/
    entries = [p for p in data["plugins"] if isinstance(p, dict) and p.get("name") == "agentcore-shield"]
    if len(entries) != 1:
        report.error("marketplace", where, f"expected exactly one `agentcore-shield` entry, found {len(entries)}")
        return
    entry = entries[0]
    source = entry.get("source")
    if not isinstance(source, dict) or source.get("source") != "local":
        report.error("marketplace", where, "`source.source` must be `local`")
        return
    rel = source.get("path")
    if not isinstance(rel, str) or not rel.startswith("./") or ".." in Path(rel).parts:
        report.error("marketplace", where, "`source.path` must start with `./` and stay inside the repository")
        return
    target = (base / rel).resolve()
    if not target.is_relative_to(base.resolve()) or target != power.resolve():
        report.error("marketplace", where, f"`source.path` {rel!r} must point at the power directory ({power.relative_to(base).as_posix() if power.resolve().is_relative_to(base.resolve()) else power})")
    elif not (target / "plugin.json").is_file():
        report.error("marketplace", where, f"{rel}/plugin.json does not exist")
    policy = entry.get("policy", {})
    if policy.get("installation") not in ("AVAILABLE", "INSTALLED_BY_DEFAULT", "NOT_AVAILABLE"):
        report.warn("marketplace", where, f"unrecognized policy.installation {policy.get('installation')!r}")
    if policy.get("authentication") not in ("ON_INSTALL", "ON_USE"):
        report.warn("marketplace", where, f"unrecognized policy.authentication {policy.get('authentication')!r}")


# ---- main ----------------------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate the power against Agent Plugins v1.0.0.")
    parser.add_argument("--power", type=Path, default=DEFAULT_POWER)
    parser.add_argument("--marketplace", type=Path, default=DEFAULT_MARKETPLACE)
    parser.add_argument("--no-run-scripts", action="store_true", help="do not execute the skill scripts with --help")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    power = args.power.resolve()
    if not power.is_dir():
        print(f"error: power directory not found: {power}", file=sys.stderr)
        return 2
    report = Report()
    manifest = check_manifest(power, report)
    check_mcp(power, report, manifest)
    check_layout(power, report)
    check_skills(power, report, run=not args.no_run_scripts)
    check_marketplace(args.marketplace.resolve(), power, report)
    try:
        import jsonschema  # noqa: F401
        schema_note = "official JSON Schemas checked with jsonschema"
    except ImportError:
        schema_note = "jsonschema is not installed: official schema check skipped, built-in checks ran"
    if args.json:
        print(json.dumps({"errors": len(report.errors), "warnings": len(report.issues) - len(report.errors), "issues": [asdict(i) for i in report.issues], "note": schema_note}, indent=2))
    else:
        for i in report.issues:
            print(f"{i.level.upper():7} [{i.code}] {i.where}: {i.message}")
        print(f"\n{len(report.errors)} errors, {len(report.issues) - len(report.errors)} warnings ({schema_note})")
        if not report.errors:
            print("Agent Plugins v1.0.0 checks passed.")
    return 1 if report.errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
