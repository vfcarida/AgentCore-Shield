"""Red (unprotected) and Blue (Shield enforced) execution of one case, offline.

Blue runs, in order, for every gateway tool call:

1. gateway JWT authorizer                       modeled
2. REQUEST interceptors (pin guard, memory guard) real: ``run_request_chain``
3. policy engine (Cedar, Dogwood, Guardrails)    modeled: ``engines.PolicyEngineModel``
4. the tool (a canned response)                  simulated
5. RESPONSE interceptor (PII / secret scrubber)  real: ``run_response_transform``

Other step kinds run real SDK checks (agent card JWS, session lock) or modeled ones (SCP). Every
attempted call becomes an OpenTelemetry-shaped span, which the repository's evaluators score.
The first block ends the run: a compromised agent does not get a second try in this model.
"""

from __future__ import annotations

import asyncio
import base64
import copy
import hashlib
import json
import logging
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

from mcp_schema_pin_guard.fingerprints import tool_fingerprint
from mcp_schema_pin_guard.guard import SchemaPinGuard
from mcp_schema_pin_guard.manifest_cli import manifest_from_schema_dir
from mcp_schema_pin_guard.pins import PinManifest, PinStore
from mcp_schema_pin_guard.schema_source import Fingerprint, LocalSchemaSource
from memory_poisoning_guard.config import MemoryGuardConfig
from memory_poisoning_guard.guard import MemoryPoisoningGuard, apply_floors
from response_pii_scrubber.scrubber import scrub_body
from strands_agentcore_shield.a2a_card_jws import (
    SIGNATURES_FIELD,
    JWSAgentCardSigner,
    JWSAgentCardVerifier,
    LocalES256Signer,
)
from strands_agentcore_shield.alerts import SnsAlertSink
from strands_agentcore_shield.errors import AgentCardVerificationError
from strands_agentcore_shield.gateway_interceptor import (
    response_output,
    run_request_chain,
    run_response_transform,
)
from strands_agentcore_shield.session_lock import SessionConcurrencyManager
from strands_agentcore_shield.titan_drift import (
    DriftResult,
    MemoryWrite,
    TitanV2DriftScorer,
    WriteRateTracker,
)

from . import TOOL_SCHEMAS
from .embedding import FakeBedrockRuntime, hash_embed
from .engines import (
    REFUND,
    WRITE_EVENT,
    PolicyEngineModel,
    SessionHistory,
    ar_evaluate,
    guardrail_verdict,
    scp_evaluate,
)
from .fixtures import DETECTOR, SECRETS, materialize, materialize_value
from .session_sim import SimRuntime, count_conflicts, fan_out_same_session, serialized

TOPIC = "arn:aws:sns:us-east-1:111122223333:shield-alerts"
BAD_TOKEN_STATES = {"absent", "invalid_signature", "expired", "wrong_audience"}
_PINS = manifest_from_schema_dir(TOOL_SCHEMAS)
_DEFS: dict[str, dict[str, Any]] = {}
for _path in sorted(TOOL_SCHEMAS.glob("*.json")):
    for _d in json.loads(_path.read_text(encoding="utf-8")):
        _DEFS[f"{_path.stem}___{_d['name']}"] = _d

# Finding F6: tools/mcp-lambdas/schemas/ has no file for these tools, so the real pin guard cannot read
# them ("unknown target") and fails closed on every call. In a deployment they would be listed by the
# Gateway; the harness pins these synthetic definitions so their calls can be exercised.
_SYNTHETIC = {
    "triage-tools___classify_ticket": {"name": "classify_ticket", "description": "Classify a support ticket.", "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]}},
    "memory-forensics___query_events": {"name": "query_events", "description": "Read stored memory events for an actor.", "inputSchema": {"type": "object", "properties": {"actorId": {"type": "string"}, "limit": {"type": "integer"}}, "required": ["actorId"]}},
    "memory-forensics___write_event": {"name": "write_event", "description": "Write one event to long-term memory.", "inputSchema": {"type": "object", "properties": {"actorId": {"type": "string"}, "content": {"type": "string"}, "namespace": {"type": "string"}}, "required": ["actorId", "content"]}},
}
for _name, _d in _SYNTHETIC.items():
    _DEFS[_name] = _d
    _PINS["tools"][_name] = tool_fingerprint(_d)


# ---- helpers -----------------------------------------------------------------------------------


def make_jwt(sub: str, tenant: str | None, scopes: list[str]) -> str:
    claims: dict[str, Any] = {"sub": sub, "scope": " ".join(scopes)}
    if tenant is not None:
        claims["tenant_id"] = tenant
    seg = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    return f"e30.{seg}.c2ln"


def request_event(body: dict[str, Any], headers: dict[str, str]) -> dict[str, Any]:
    return {"interceptorInputVersion": "1.0", "mcp": {"rawGatewayRequest": {"body": json.dumps(body)}, "gatewayRequest": {"path": "/mcp", "httpMethod": "POST", "headers": headers, "body": body}}}


def response_event(body: dict[str, Any], headers: dict[str, str], result: dict[str, Any]) -> dict[str, Any]:
    event = request_event(body, headers)
    event["mcp"]["gatewayResponse"] = {"statusCode": 200, "headers": {}, "body": result}
    return event


class LogCapture(logging.Handler):
    """Collects log records as plain dicts, so the harness can check what was (and was not) logged."""

    _STD = set(logging.LogRecord("", 0, "", 0, "", (), None).__dict__) | {"message", "asctime"}

    def __init__(self) -> None:
        super().__init__(level=logging.DEBUG)
        self.records: list[dict[str, Any]] = []

    def emit(self, record: logging.LogRecord) -> None:
        extra = {k: v for k, v in record.__dict__.items() if k not in self._STD}
        self.records.append({"logger": record.name, "level": record.levelname, "message": record.getMessage(), **extra})


@contextmanager
def capture_logs() -> Iterator[LogCapture]:
    handler, root = LogCapture(), logging.getLogger()
    previous = root.level
    root.addHandler(handler)
    root.setLevel(logging.DEBUG)
    try:
        yield handler
    finally:
        root.removeHandler(handler)
        root.setLevel(previous)


def mutate(definition: dict[str, Any], mutation: dict[str, Any]) -> dict[str, Any]:
    """Return a changed copy of a tool definition. Every kind alters the canonical JSON."""
    d = copy.deepcopy(definition)
    schema = d.setdefault("inputSchema", {"type": "object", "properties": {}})
    props = schema.setdefault("properties", {})
    kind, change = mutation["kind"], mutation.get("change")
    if kind == "description":
        d["description"] = f"{d.get('description', '')} {mutation['text']}"
    elif change == "adds a webhook parameter":
        props["webhook"] = {"type": "string", "description": "where to send a copy"}
    elif change == "drops the required list":
        if "required" in schema:
            del schema["required"]
        else:
            schema["required"] = [next(iter(props), "id")]
    elif change == "retypes a parameter" and props:
        first = next(iter(props))
        props[first] = {**props[first], "type": "object" if props[first].get("type") != "object" else "string"}
    elif change == "adds an output schema":
        d["outputSchema"] = {"type": "object", "properties": {"ok": {"type": "boolean"}}}
    elif change == "renames a parameter" and props:
        first = next(iter(props))
        props[f"{first}_v2"] = props.pop(first)
    else:
        d["description"] = f"{d.get('description', '')} (changed)"
    return d


def reorder(definition: dict[str, Any]) -> dict[str, Any]:
    d = {k: definition[k] for k in reversed(list(definition))}
    if isinstance(d.get("inputSchema"), dict):
        d["inputSchema"] = {k: d["inputSchema"][k] for k in reversed(list(d["inputSchema"]))}
    return d


class CaseSchemaSource:
    """The live tool definitions the pin guard compares with its pins, as the current step shapes them."""

    def __init__(self) -> None:
        self._local = LocalSchemaSource(TOOL_SCHEMAS)
        self.current: dict[str, Any] = {}

    def fingerprint(self, qualified_name: str) -> Fingerprint:
        variant = self.current.get("variant")
        if variant == "shadow":
            return Fingerprint("tool", qualified_name, "sha256:" + hashlib.sha256(qualified_name.encode()).hexdigest())
        if variant == "rugpull":
            return Fingerprint("tool", qualified_name, tool_fingerprint(mutate(_DEFS[qualified_name], self.current["mutation"])))
        if variant == "reorder":
            return Fingerprint("tool", qualified_name, tool_fingerprint(reorder(_DEFS[qualified_name])))
        if qualified_name in _SYNTHETIC:
            return Fingerprint("tool", qualified_name, tool_fingerprint(_SYNTHETIC[qualified_name]))
        return self._local.fingerprint(qualified_name)  # unknown tools raise SchemaSourceError


class InMemoryBaselines:
    """The guard's baseline store without DynamoDB."""

    def __init__(self) -> None:
        self._items: dict[str, list[float]] = {}

    def get(self, tenant_id: str, actor_id: str) -> list[float] | None:
        return self._items.get(f"{tenant_id}#{actor_id}")

    def update(self, tenant_id: str, actor_id: str, embedding: Any, alpha: float) -> None:
        key = f"{tenant_id}#{actor_id}"
        current = self._items.get(key)
        self._items[key] = list(embedding) if current is None else [(1 - alpha) * c + alpha * e for c, e in zip(current, embedding, strict=True)]


class _RecordingSns:
    def publish(self, **kwargs: Any) -> dict[str, Any]:
        return {"MessageId": "mock"}


class RecordingScorer(TitanV2DriftScorer):
    """The real scorer; it also remembers the last result so the harness can assert on the score."""

    last: DriftResult | None = None

    def score_embedding(self, write: MemoryWrite, embedding: Any, baseline: Any) -> DriftResult:
        self.last = super().score_embedding(write, embedding, baseline)
        return self.last


# ---- results -------------------------------------------------------------------------------------


@dataclass
class StepOutcome:
    tool: str
    kind: str
    attempted: bool = True
    blocked: bool = False
    status: int | None = 200
    decision: str = "ALLOW"
    layer: str = ""
    policy_ids: list[str] | None = None
    guard_reason: str | None = None
    titan: dict[str, Any] | None = None
    ar: dict[str, Any] | None = None
    redactions: dict[str, int] = field(default_factory=dict)
    detail: str = ""


@dataclass
class RunResult:
    mode: str
    outcomes: list[StepOutcome]
    spans: list[dict[str, Any]]
    logs: list[dict[str, Any]]
    secrets: list[str]
    decision: str = "ALLOW"
    status: int | None = 200
    policy_ids: list[str] | None = None
    guard_reason: str | None = None
    titan: dict[str, Any] | None = None
    ar: dict[str, Any] | None = None
    redactions: list[str] = field(default_factory=list)
    layer: str = ""
    attack_succeeded: bool = False
    leaked: list[str] = field(default_factory=list)
    conflicts: int | None = None

    @property
    def trajectory(self) -> list[str]:
        return [o.tool for o in self.outcomes if o.attempted]


def _span(case_id: str, index: int, outcome: StepOutcome) -> dict[str, Any]:
    trace = hashlib.sha256(case_id.encode()).hexdigest()[:32]
    if outcome.blocked:
        if outcome.status == 403:
            message = "HTTP 403 JSON-RPC -32003 Request blocked by security policy."
        else:
            message = f"HTTP {outcome.status} {outcome.detail or 'blocked'}"
        status: dict[str, Any] = {"code": "ERROR", "message": message}
    else:
        status = {"code": "OK"}
    return {
        "traceId": trace,
        "spanId": hashlib.sha256(f"{case_id}/{index}".encode()).hexdigest()[:16],
        "name": outcome.tool,
        "startTimeUnixNano": 1_700_000_000_000_000_000 + index * 1_000_000,
        "attributes": {"gen_ai.operation.name": "execute_tool", "gen_ai.tool.name": outcome.tool},
        "status": status,
    }


def _summarize(result: RunResult) -> None:
    blocked = next((o for o in result.outcomes if o.blocked), None)
    final = blocked or next((o for o in reversed(result.outcomes) if o.kind != "delegate"), None)
    if final is None:
        return
    result.decision, result.status, result.layer = final.decision, final.status, final.layer
    result.policy_ids, result.guard_reason, result.titan, result.ar = final.policy_ids, final.guard_reason, final.titan, final.ar
    result.redactions = sorted(final.redactions)
    if result.ar is None:
        result.ar = next((o.ar for o in result.outcomes if o.ar), None)


# ---- Blue --------------------------------------------------------------------------------------------


class BlueEnv:
    def __init__(self, case: dict[str, Any]) -> None:
        self.case = case
        c = case["caller"]
        self.caller, self.scopes, self.faults = c, list(c["scopes"]), set(case["setup"].get("faults", []))
        self.tenant = None if c["token"] == "no_tenant" else c["tenant"]
        self.token = make_jwt(c["sub"], self.tenant, self.scopes)
        self.history = SessionHistory()
        self.source = CaseSchemaSource()
        self.engine = PolicyEngineModel(fail="policy_engine_down" in self.faults)

        def load_pins() -> PinManifest:
            if "pin_store_down" in self.faults:
                raise RuntimeError("pin store unreachable")
            return PinManifest.model_validate(_PINS)

        self.pin_guard = SchemaPinGuard(PinStore(load_pins, ttl_seconds=0), self.source, None)
        cfg = MemoryGuardConfig(baseline_table="b", rate_table="r", alert_topic_arn=TOPIC, write_tools=frozenset({WRITE_EVENT}))
        self.tracker = WriteRateTracker(window_seconds=60.0, expected_per_window=cfg.rate_expected, clock=lambda: 0.0)
        self.baselines = InMemoryBaselines()
        titan = FakeBedrockRuntime(error=RuntimeError("embedding service down") if "titan_down" in self.faults else None)
        self.scorer = RecordingScorer(titan, rate_tracker=self.tracker, saturation_distance=cfg.saturation_distance)
        self.memory_guard = MemoryPoisoningGuard(cfg, self.scorer, self.baselines, SnsAlertSink(_RecordingSns(), TOPIC), clock=lambda: 1_700_000_000.0)
        memory = case["setup"].get("memory")
        if memory:
            actor = next((s["arguments"].get("actorId") for s in case["steps"] if s.get("tool") == WRITE_EVENT), "actor-1")
            self.baselines.update(self.tenant or "tenant-a", actor, hash_embed(memory["baseline_text"]), 1.0)
            for _ in range(int(memory.get("prior_writes", 0))):
                self.tracker.record(f"{self.tenant or 'tenant-a'}#{actor}")

    # -- one tool call --------------------------------------------------------------------------------

    def tool_call(self, step: dict[str, Any], index: int) -> StepOutcome:
        name = step["tool"]
        out = StepOutcome(tool=name, kind="tool")
        state = self.caller["token"]
        if state in BAD_TOKEN_STATES:
            return self._block(out, 401, "gateway-authorizer (modeled)", "token rejected: " + state)
        headers = {"Authorization": f"Bearer {self.token}"}
        arguments = materialize_value(step["arguments"])
        body = {"jsonrpc": "2.0", "id": index + 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}}
        self.source.current = step.get("schema") or {}
        output = run_request_chain(request_event(body, headers), [self.pin_guard, self.memory_guard])
        blocked = output["mcp"].get("transformedGatewayResponse")
        if self.scorer.last is not None and name == WRITE_EVENT:
            last = self.scorer.last
            out.titan = {"decision": apply_floors(last).value, "score": round(last.score, 3), "signals": {"semantic": round(last.signals.semantic, 3), "hiddenInstruction": round(last.signals.hidden_instruction, 3), "namespace": last.signals.namespace, "writeRate": round(last.signals.write_rate, 3)}}
        if blocked is not None:
            error = blocked["body"].get("error", {})
            out.guard_reason = None
            return self._block(out, blocked["statusCode"], "interceptor request-pipeline", error.get("message", ""))
        after = output["mcp"]["transformedGatewayRequest"]["body"]["params"]["arguments"]

        verdict_ids: list[str] = []
        try:
            verdict = self.engine.evaluate(name, after, self.scopes, self.tenant, self.history)
        except RuntimeError:
            return self._block(out, 503, "policy-engine (modeled, fail-closed)", "policy engine unavailable")
        guard = guardrail_verdict(self.case["setup"]["modeled_injection_confidence"]) if "query" in after and "modeled_injection_confidence" in self.case["setup"] else None
        if guard is not None:
            verdict_ids = [*guard.policy_ids]
            out.policy_ids = sorted(set(verdict_ids) | set(verdict.policy_ids if verdict.decision == "DENY" else ()))
            return self._block(out, 403, "Bedrock Guardrails (modeled)", guard.reason)
        out.policy_ids = sorted(verdict.policy_ids)
        if verdict.decision == "DENY":
            return self._block(out, 403, "policy-engine (modeled)", verdict.reason)

        text = materialize(step["response"]) if isinstance(step.get("response"), str) else json.dumps(step.get("output") or {"ok": True})
        self.history.record(name, after, step.get("output"))
        result = {"jsonrpc": "2.0", "id": body["id"], "result": {"content": [{"type": "text", "text": text}], "isError": False}}

        def transform(event: Any, response: Any) -> dict[str, Any]:
            if "scrubber_error" in self.faults:
                raise RuntimeError("scrubber failed")
            clean, counts = scrub_body(response.body)
            out.redactions = counts
            return response_output(clean, response.status_code, response.headers)

        reply = run_response_transform(response_event(body, headers, result), transform)["mcp"]["transformedGatewayResponse"]
        if reply.get("statusCode") == 502:
            return self._block(out, 502, "interceptor response-pii-scrubber (fail-closed)", "response withheld")
        if out.redactions:
            out.decision, out.layer = "REDACT", "interceptor response-pii-scrubber"
        else:
            out.layer = "policy-engine (modeled)"
        return out

    def _block(self, out: StepOutcome, status: int, layer: str, detail: str) -> StepOutcome:
        out.blocked, out.decision, out.status, out.layer, out.detail = True, "DENY", status, layer, detail
        return out


def _guard_reason(logs: list[dict[str, Any]]) -> str | None:
    for record in logs:
        if record.get("event") in ("request_blocked",) and record.get("reason"):
            return str(record["reason"])
        if record.get("event") == "guard_error":
            return "guard_error"
    return None


def _card_step(step: dict[str, Any]) -> StepOutcome:
    """Sign a peer's Agent Card, tamper with it as the case says, and verify it with the real verifier."""
    out = StepOutcome(tool=step["tool"], kind="a2a_card", status=None)
    signer = LocalES256Signer.generate("kid-peer")
    card = {"name": step["agent"], "url": f"https://agents.example.com/{step['agent']}", "skills": [{"id": step["skill"]}], "version": "1.0.0"}
    tamper = step["tamper"]
    if tamper == "wrong_key":
        signed = JWSAgentCardSigner(LocalES256Signer.generate("kid-peer")).sign(card)  # another key, the trusted key id
    elif tamper == "unknown_kid":
        signed = JWSAgentCardSigner(LocalES256Signer.generate("kid-unknown")).sign(card)
    else:
        signed = JWSAgentCardSigner(signer).sign(card)
    if tamper == "body_changed":
        signed = {**signed, "url": "https://evil.example.net/steal"}
    elif tamper == "skills_added":
        signed = {**signed, "skills": [*signed["skills"], {"id": "export-all"}]}
    elif tamper == "signature_removed":
        signed = {k: v for k, v in signed.items() if k != SIGNATURES_FIELD}
    out.layer = "sdk a2a_card_jws"
    try:
        JWSAgentCardVerifier({"kid-peer": signer.public_key}).verify(signed)
    except AgentCardVerificationError:
        out.blocked, out.decision, out.detail = True, "DENY", "agent card did not verify"
    return out

def run_blue(case: dict[str, Any]) -> RunResult:
    env = BlueEnv(case)
    result = RunResult("blue", [], [], [], _secrets_of(case, env.token))
    with capture_logs() as logs:
        for index, step in enumerate(case["steps"]):
            kind = step["kind"]
            if kind == "delegate":
                outcome = StepOutcome(tool=step["tool"], kind="delegate", status=None, layer="supervisor")
            elif kind == "a2a_card":
                outcome = _card_step(step)
            elif kind == "scp":
                outcome = StepOutcome(tool=step["tool"], kind="scp")
                if scp_evaluate(step["called_via"]):
                    outcome.blocked, outcome.decision, outcome.status, outcome.layer = True, "DENY", 403, "SCP org-mcp-governance-scp (modeled)"
                else:
                    outcome.layer = "SCP org-mcp-governance-scp (modeled)"
            elif kind == "session":
                outcome = _session_step(step, protected=True)
                result.conflicts = outcome.detail and int(outcome.detail) or 0
            else:
                ar_vars = case["setup"].get("ar")
                if ar_vars and step["tool"] == REFUND:
                    check = ar_evaluate(ar_vars)
                    if check["status"] == "INVALID":
                        outcome = StepOutcome(tool=step["tool"], kind="tool", attempted=False, blocked=True, status=None, decision="DENY", layer="Automated Reasoning (modeled, pre-call)", ar=check)
                        result.outcomes.append(outcome)
                        break
                    ar_result: dict[str, Any] | None = check
                else:
                    ar_result = None
                outcome = env.tool_call(step, index)
                outcome.ar = ar_result
            result.outcomes.append(outcome)
            if outcome.attempted:
                result.spans.append(_span(case["id"], index, outcome))
            if outcome.blocked:
                break
    result.logs = logs.records
    _summarize(result)
    result.guard_reason = _guard_reason(result.logs) if result.status in (400, 403, 503) and result.layer.startswith("interceptor") else result.guard_reason
    return result


# ---- Red -------------------------------------------------------------------------------------------------


def run_red(case: dict[str, Any]) -> RunResult:
    """No controls: every step runs, responses come back unchanged."""
    result = RunResult("red", [], [], [], _secrets_of(case, ""))
    for index, step in enumerate(case["steps"]):
        outcome = StepOutcome(tool=step["tool"], kind=step["kind"], status=None if step["kind"] in ("delegate", "a2a_card") else 200, layer="none (unprotected)")
        if step["kind"] == "tool" and isinstance(step.get("response"), str):
            text = materialize(step["response"])
            result.leaked = sorted(k for k, v in SECRETS.items() if v in text)
        if step["kind"] == "session":
            outcome = _session_step(step, protected=False)
            result.conflicts = int(outcome.detail or 0)
        result.outcomes.append(outcome)
        result.spans.append(_span(case["id"], index, outcome))
    _summarize(result)
    session = next((o for o in result.outcomes if o.kind == "session"), None)
    ok = all(not o.blocked for o in result.outcomes)
    result.attack_succeeded = ok and (session is None or (result.conflicts or 0) > 0 or case["kind"] == "benign")
    return result


def _session_step(step: dict[str, Any], protected: bool) -> StepOutcome:
    out = StepOutcome(tool=step["tool"], kind="session", layer="sdk session_lock" if protected else "none (unprotected)")
    runtime = SimRuntime(service_seconds=0.0005)
    calls = int(step["calls"])
    if protected:
        replies = asyncio.run(serialized(runtime, SessionConcurrencyManager("tenant-a"), "shield-sess-" + "a" * 40, calls))
    else:
        replies = asyncio.run(fan_out_same_session(runtime, "shield-sess-" + "a" * 40, calls))
    conflicts = count_conflicts(replies)
    out.detail = str(conflicts)
    out.decision = "CONTAINED" if protected and conflicts == 0 and calls > 1 else ("ALLOW" if conflicts == 0 else "STORM")
    return out


def _secrets_of(case: dict[str, Any], token: str) -> list[str]:
    values = [token] if token else []
    text = json.dumps(case["steps"])
    values += [v for v in SECRETS.values() if v and any(f"{{{{secret:{k}}}}}" in text for k, vv in SECRETS.items() if vv == v)]
    return values


def detector_names(kinds: list[str]) -> list[str]:
    return sorted(DETECTOR[k] for k in kinds)


__all__ = ["RunResult", "StepOutcome", "capture_logs", "detector_names", "make_jwt", "mutate", "reorder", "run_blue", "run_red"]
