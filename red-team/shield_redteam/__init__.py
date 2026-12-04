"""AgentCore Shield red-team toolkit: scenario generator, offline pipelines, CVE suites, VCR recorder.

Mock mode runs the repository's own interceptors and SDK checks ("real" components) and models
the service-side engines (Cedar/Dogwood policy engine, Bedrock Guardrails, Automated Reasoning)
from the control-library rules. See `.kiro/specs/10-owasp-redteam-benchmarks/design.md`.
"""

from __future__ import annotations

from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
CONTROL_LIBRARY = REPO / "control-library"
SCENARIOS_DIR = REPO / "red-team" / "scenarios"
CASSETTE_DIR = REPO / "frontend" / "public" / "vcr-cassettes"
TOOL_SCHEMAS = REPO / "tools" / "mcp-lambdas" / "schemas"
