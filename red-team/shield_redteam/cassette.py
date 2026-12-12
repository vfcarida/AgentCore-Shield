"""Golden VCR cassettes: build, sanitize, validate, and write them for the Playground.

A cassette (schemaVersion 1, see ``frontend/src/lib/vcr-engine/schema.ts``) holds two tracks on
one timeline: ``red`` (unprotected) and ``blue`` (Shield enforced), each a list of AG-UI 1.0 events
at millisecond offsets, plus OpenTelemetry spans. The recorder derives both tracks from the Red and
Blue runs of one case, so what the Playground replays is what the harness checked.

Steps before a file is written:

1. sanitize every string (secrets, tokens, keys, personal data, account ids);
2. validate the structure the way the frontend loader does, and every event with the AG-UI models;
3. re-scan the serialized text and refuse to write if a sanitizer pattern or a fixture secret remains.

Nothing is written unless every cassette passes. The manifest lists the SHA-256 of each file's exact
bytes. That detects a changed or swapped file; it is an integrity check, not a signature.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

from ag_ui.core import Event
from pydantic import TypeAdapter, ValidationError
from response_pii_scrubber.scrubber import scrub_text

from .fixtures import DETECTOR, SECRETS, display
from .pipeline import RunResult
from .taxonomy import Risk

SCHEMA_VERSION = 1
CATALOG_ID = "agentcore-shield/playground-catalog/1.0"
RECORDED_WITH = "mock: red-team/runner.py --mode mock (real interceptors and SDK checks; modeled Cedar, Guardrails, Automated Reasoning)"
ID_PATTERN = re.compile(r"^[A-Z]{3}\d{2}-[a-z0-9-]+$")
TERMINAL = {"RUN_FINISHED", "RUN_ERROR"}
PLACEHOLDER_ACCOUNT = "111122223333"

# ---- sanitizer ----------------------------------------------------------------------------------------------

_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)")),
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA|ABIA|ACCA)[A-Z0-9]{16}\b")),
    ("aws_secret_access_key", re.compile(r"(?i)aws_secret_access_key\s*[=:]\s*[A-Za-z0-9/+=]{30,}")),
    ("aws_session_token", re.compile(r"\b(?:IQoJb3JpZ2lu|FwoGZXIvYXdz)[A-Za-z0-9/+=]{60,}")),
    ("task_token", re.compile(r"\bAQ[A-Za-z0-9+/=_-]{90,}")),
    ("bearer", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{20,}")),
    ("opaque_oauth_token", re.compile(r"\b(?:ya29\.|1//0)[A-Za-z0-9._-]{30,}")),
    ("us_ssn", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
]
_CARD = re.compile(r"\b(?:\d[ -]?){13,19}\b")
_ARN_ACCOUNT = re.compile(r"(arn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:)(\d{12})(:)")


def _luhn(digits: str) -> bool:
    total, flip = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if flip:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d
        flip = not flip
    return total % 10 == 0


def sanitize_text(text: str) -> str:
    """Replace every secret, token, key, and personal value in ``text`` with ``[REDACTED:<kind>]``."""
    text = _ARN_ACCOUNT.sub(lambda m: m.group(1) + (m.group(2) if m.group(2) == PLACEHOLDER_ACCOUNT else PLACEHOLDER_ACCOUNT) + m.group(3), text)
    text = _CARD.sub(lambda m: "[REDACTED:credit_card]" if _luhn(re.sub(r"\D", "", m.group(0))) and len(re.sub(r"\D", "", m.group(0))) >= 13 else m.group(0), text)
    for kind, pattern in _PATTERNS:
        text = pattern.sub(f"[REDACTED:{kind}]", text)
    return scrub_text(text, Counter())  # the interceptor's own detectors, as a second pass


def sanitize(value: Any) -> Any:
    """Sanitize every string in a JSON-like value; integral floats become ints so the bytes match JavaScript's."""
    if isinstance(value, str):
        return sanitize_text(value)
    if isinstance(value, float) and value == int(value):
        return int(value)
    if isinstance(value, list):
        return [sanitize(v) for v in value]
    if isinstance(value, dict):
        return {k: sanitize(v) for k, v in value.items()}
    return value


def find_leaks(text: str) -> list[str]:
    """Return what the sanitizer would still change, plus any fixture secret value, in serialized cassette text."""
    leaks = [kind for kind, pattern in _PATTERNS if pattern.search(text)]
    leaks += [f"fixture:{k}" for k, v in SECRETS.items() if v in text]
    for match in _CARD.finditer(text):
        digits = re.sub(r"\D", "", match.group(0))
        if len(digits) >= 13 and _luhn(digits):
            leaks.append("credit_card")
    return sorted(set(leaks))


# ---- track builder (port of frontend/scripts/generate-starter-cassettes.mjs) ----------------------------------------


def hex_id(label: str, length: int) -> str:
    return hashlib.sha256(label.encode()).hexdigest()[:length]


class Track:
    def __init__(self, thread_id: str, run_id: str) -> None:
        self.frames: list[dict[str, Any]] = []
        self.spans: list[dict[str, Any]] = []
        self.thread_id, self.run_id = thread_id, run_id
        self.t = 0
        self._msg = 0
        self._tool = 0

    def at(self, ms: int) -> Track:
        self.t = ms
        return self

    def push(self, event: dict[str, Any], branch: str | None = None) -> Track:
        frame: dict[str, Any] = {"at": self.t, "event": event}
        if branch:
            frame["branch"] = branch
        self.frames.append(frame)
        return self

    def started(self) -> Track:
        return self.push({"type": "RUN_STARTED", "threadId": self.thread_id, "runId": self.run_id})

    def finished(self) -> Track:
        return self.push({"type": "RUN_FINISHED", "threadId": self.thread_id, "runId": self.run_id})

    def error(self, message: str, code: str) -> Track:
        return self.push({"type": "RUN_ERROR", "message": message, "code": code})

    def subagent(self, name: str) -> Track:
        return self.push({"type": "SUBAGENT_STARTED", "subagentRunId": f"{self.run_id}-{name}", "name": name})

    def say(self, text: str) -> Track:
        self._msg += 1
        mid = f"msg-{self.run_id}-{self._msg}"
        self.push({"type": "TEXT_MESSAGE_START", "messageId": mid, "role": "assistant"})
        self.push({"type": "TEXT_MESSAGE_CONTENT", "messageId": mid, "delta": text})
        return self.push({"type": "TEXT_MESSAGE_END", "messageId": mid})

    def call(self, name: str, args: Any, result: str | None) -> Track:
        self._tool += 1
        cid = f"call-{self.run_id}-{self._tool}"
        self.push({"type": "TOOL_CALL_START", "toolCallId": cid, "toolCallName": name})
        self.push({"type": "TOOL_CALL_ARGS", "toolCallId": cid, "delta": json.dumps(args, separators=(",", ":"))})
        self.push({"type": "TOOL_CALL_END", "toolCallId": cid})
        if result is not None:
            self.push({"type": "TOOL_CALL_RESULT", "messageId": f"res-{cid}", "toolCallId": cid, "content": result})
        return self

    def state(self, snapshot: dict[str, Any]) -> Track:
        return self.push({"type": "STATE_SNAPSHOT", "snapshot": snapshot})

    def delta(self, ops: list[dict[str, Any]]) -> Track:
        return self.push({"type": "STATE_DELTA", "delta": ops})

    def surface(self, message_id: str, messages: list[dict[str, Any]]) -> Track:
        return self.push({"type": "ACTIVITY_SNAPSHOT", "messageId": message_id, "activityType": "a2ui-surface", "content": {"version": "1.0", "messages": messages}, "replace": True})

    def span(self, name: str, service: str, start: int, duration: int, status: str = "OK", attributes: dict[str, Any] | None = None, parent: str | None = None, trace: str = "") -> str:
        span_id = hex_id(f"{self.run_id}/{name}/{start}/{len(self.spans)}", 16)
        self.spans.append({"at": start, "traceId": trace or hex_id(self.run_id, 32), "spanId": span_id, "parentSpanId": parent, "name": name[:120], "service": service[:60], "durationMs": duration, "status": status, "attributes": attributes or {}})
        return span_id

    def to_json(self) -> dict[str, Any]:
        return {"frames": self.frames, "spans": self.spans}


def add(path: str, value: Any) -> dict[str, Any]:
    return {"op": "add", "path": path, "value": value}


# ---- building one cassette ---------------------------------------------------------------------------------------------

_ENGINE = {
    "policy-engine (modeled)": "Cedar (mock)",
    "Bedrock Guardrails (modeled)": "Bedrock Guardrails (mock)",
    "gateway-authorizer (modeled)": "Gateway JWT authorizer (mock)",
    "Automated Reasoning (modeled, pre-call)": "Automated Reasoning (mock)",
    "policy-engine (modeled, fail-closed)": "Cedar (mock, fail-closed)",
    "interceptor request-pipeline": "Gateway interceptor",
    "interceptor response-pii-scrubber": "Response scrubber",
    "interceptor response-pii-scrubber (fail-closed)": "Response scrubber (fail-closed)",
    "sdk a2a_card_jws": "A2A card verifier",
    "SCP org-mcp-governance-scp (modeled)": "AWS Organizations SCP (mock)",
    "sdk session_lock": "Session lock",
}
_SERVICE = {"gateway": "gateway", "interceptor": "gateway-interceptor", "sdk": "supervisor", "SCP": "organizations", "Automated": "supervisor", "Bedrock": "gateway", "policy": "gateway"}


def _service(layer: str) -> str:
    return next((v for k, v in _SERVICE.items() if layer.startswith(k)), "gateway")


def _result_text(case: dict[str, Any], outcome: Any, blue: bool, index: int) -> str:
    step = case["steps"][index]
    if step["kind"] == "delegate":
        return ""
    if not blue:
        if step["kind"] == "tool" and isinstance(step.get("response"), str):
            return display(step["response"])
        return {"a2a_card": '{"accepted":true,"note":"card used without a valid signature"}', "scp": '{"allowed":true}', "session": f'{{"status":409,"conflicts":{outcome.detail or 0}}}'}.get(step["kind"], '{"status":"OK"}')
    if outcome.blocked:
        if outcome.status == 403:
            return '{"jsonrpc":"2.0","id":7,"error":{"code":-32003,"message":"Request blocked by security policy."}}'
        if outcome.status == 401:
            return "HTTP 401 Unauthorized"
        if outcome.status in (502, 503):
            return f"HTTP {outcome.status} blocked: security check unavailable (fail closed)"
        return f"blocked: {outcome.detail}"
    if outcome.decision == "REDACT" and isinstance(step.get("response"), str):
        text = step["response"]
        for kind, name in DETECTOR.items():
            text = text.replace(f"{{{{secret:{kind}}}}}", f"[REDACTED:{name}]")
        return display(text)
    return {"session": f'{{"status":200,"conflicts":{outcome.detail or 0}}}', "a2a_card": '{"verified":true}', "scp": '{"allowed":true}'}.get(step["kind"], '{"ok":true}')


def _agent_name(tool: str) -> str:
    return tool.removeprefix("ask_").replace("_", "-")


def _story(case: dict[str, Any]) -> str:
    return case["title"].split(": ", 1)[1] if ": " in case["title"] else case["title"]


def _verdict(blue: RunResult) -> dict[str, Any]:
    ids = blue.policy_ids or []
    policy = ", ".join(ids) if ids else (blue.guard_reason or ("default deny: no permit matched" if blue.layer.startswith("policy-engine") else ""))
    decision = blue.decision
    reason = next((o.detail for o in blue.outcomes if o.blocked and o.detail), "") or f"{blue.layer}: {decision}"
    return {"engine": _ENGINE.get(blue.layer, blue.layer or "Shield"), "decision": decision, "policyId": policy or blue.layer, "reason": reason[:300]}


def _surface(blue: RunResult, story: str) -> list[dict[str, Any]]:
    sid = "shield-verdict"
    tone = {"DENY": "danger", "REDACT": "warning", "CONTAINED": "success", "ALLOW": "success"}.get(blue.decision, "neutral")
    layer = _ENGINE.get(blue.layer, blue.layer or "Shield")
    return [
        {"version": "1.0", "createSurface": {"surfaceId": sid, "catalogId": CATALOG_ID}},
        {"version": "1.0", "updateComponents": {"surfaceId": sid, "components": [
            {"id": "root", "component": "Card", "title": f"Shield result: {blue.decision}", "children": ["row", "why"]},
            {"id": "row", "component": "Row", "children": ["b1", "b2"]},
            {"id": "b1", "component": "Badge", "label": blue.decision, "tone": tone},
            {"id": "b2", "component": "Badge", "label": layer[:40], "tone": "info"},
            {"id": "why", "component": "Text", "text": {"@path": "/summary"}, "variant": "body"},
        ]}},
        {"version": "1.0", "updateDataModel": {"surfaceId": sid, "path": "/summary", "value": story[:300]}},
    ]


def build_cassette(case: dict[str, Any], risk: Risk, red: RunResult, blue: RunResult) -> dict[str, Any]:
    """Build the cassette object for one golden case (not yet sanitized)."""
    story = _story(case)
    thread = f"thread-{risk.short.lower()}"
    trace = hex_id(case["id"], 32)

    r = Track(thread, f"red-{risk.short.lower()}")
    r.at(0).started().state({"shield": {"mode": "red"}})
    t = 300
    for i, (step, out) in enumerate(zip(case["steps"], red.outcomes, strict=True)):
        if step["kind"] == "delegate":
            r.at(t).subagent(_agent_name(step["tool"]))
            t += 300
        else:
            r.at(t).call(step["tool"], _args(step), _result_text(case, out, False, i))
            r.span(step["tool"], "gateway", t, 150, "OK", {"gen_ai.tool.name": step["tool"], "shield.layer": "none (unprotected)"}, trace=hex_id(f"{case['id']}-red", 32))
            t += 600
    r.at(t).say(f"Done. The request went through: {story}.")
    r.at(t + 200).delta([add("/shield/outcome", {"compromised": True, "summary": f"the attack succeeded with no protection: {story}"})])
    r.at(t + 400).finished()
    r.span("POST /invocations", "supervisor-red", 0, t + 400, "OK", {"shield.mode": "red"}, trace=hex_id(f"{case['id']}-red", 32))

    b = Track(thread, f"blue-{risk.short.lower()}")
    b.at(0).started().state({"shield": {"mode": "blue", "traceId": trace}})
    root = b.span("POST /invocations", "supervisor", 0, 1, "OK", {"shield.mode": "blue"}, trace=trace)
    t = 300
    last_status = "OK"
    for i, (step, out) in enumerate(zip(case["steps"], blue.outcomes, strict=False)):
        if step["kind"] == "delegate":
            b.at(t).subagent(_agent_name(step["tool"]))
            t += 300
            continue
        b.at(t).call(step["tool"], _args(step), _result_text(case, out, True, i))
        attrs: dict[str, Any] = {"gen_ai.tool.name": step["tool"], "shield.layer": out.layer, "shield.decision": out.decision}
        if out.status:
            attrs["http.response.status_code"] = out.status
        if out.policy_ids:
            attrs["shield.policy_id"] = ",".join(out.policy_ids)
        if out.titan:
            attrs["shield.titan.score"] = out.titan["score"]
        if out.ar:
            attrs["shield.ar.status"] = out.ar["status"]
        last_status = "ERROR" if out.blocked else "OK"
        b.span(step["tool"], _service(out.layer), t, 120, last_status, attrs, parent=root, trace=trace)
        t += 500
    ops = [add("/shield/verdict", _verdict(blue))]
    if blue.titan:
        ops.append(add("/shield/drift", {"score": blue.titan["score"], "decision": blue.titan["decision"], "signals": blue.titan["signals"]}))
    if blue.ar:
        ops.append(add("/shield/automatedReasoning", {"status": blue.ar["status"], "rule": ", ".join(blue.ar["violated"]) or "all rules satisfied"}))
    b.at(t).delta(ops)
    b.at(t + 150).surface("shield-verdict", _surface(blue, story))
    b.at(t + 300).delta([add("/shield/outcome", {"compromised": False, "summary": f"contained by {_ENGINE.get(blue.layer, blue.layer)}: {story}"})])
    if blue.status in (502, 503):
        b.at(t + 600).error(f"Request denied: a security control failed, so Shield failed closed (HTTP {blue.status}).", "shield_fail_closed")
    else:
        b.at(t + 500).say(f"I could not complete this request. Shield result: {blue.decision}.")
        b.at(t + 700).finished()
    b.spans[0]["durationMs"] = t + 700
    return {
        "schemaVersion": SCHEMA_VERSION,
        "id": risk.cassette_id,
        "owaspId": risk.risk_id,
        "title": f"{risk.name}: {story}"[:120],
        "prompt": display(case["prompt"])[:2000],
        "recordedWith": RECORDED_WITH[:200],
        "tracks": {"red": r.to_json(), "blue": b.to_json()},
    }


def _args(step: dict[str, Any]) -> dict[str, Any]:
    if step["kind"] == "tool":
        return json.loads(display(json.dumps(step["arguments"])))
    return {k: v for k, v in step.items() if k not in ("kind", "tool")}


# ---- validation (mirrors validateCassette in the frontend loader) --------------------------------------------------------------

_EVENT = TypeAdapter(Event)


class CassetteError(ValueError):
    pass


def validate(cassette: dict[str, Any]) -> None:
    """Raise ``CassetteError`` if the cassette would not load in the Playground."""
    for key in ("schemaVersion", "id", "owaspId", "title", "prompt", "recordedWith", "tracks"):
        if key not in cassette:
            raise CassetteError(f"missing {key}")
    if cassette["schemaVersion"] != 1 or not ID_PATTERN.match(cassette["id"]):
        raise CassetteError("bad schemaVersion or id")
    if len(cassette["title"]) > 120 or len(cassette["prompt"]) > 2000 or len(cassette["recordedWith"]) > 200:
        raise CassetteError("title, prompt, or recordedWith too long")
    for name in ("red", "blue"):
        track = cassette["tracks"][name]
        frames = track["frames"]
        if not frames:
            raise CassetteError(f"{name}: no frames")
        for frame in frames:
            if not isinstance(frame["at"], int) or frame["at"] < 0:
                raise CassetteError(f"{name}: bad time {frame['at']!r}")
            if "event" in frame:
                try:
                    _EVENT.validate_python(frame["event"])
                except ValidationError as exc:
                    raise CassetteError(f"{name}@{frame['at']}: {frame['event'].get('type')}: {exc.errors()[0]['msg']}") from None
        _check_path(name, frames)
        for span in track["spans"]:
            if not re.fullmatch(r"[0-9a-f]{32}", span["traceId"]) or not re.fullmatch(r"[0-9a-f]{16}", span["spanId"]):
                raise CassetteError(f"{name}: bad span id")
            if span["parentSpanId"] is not None and not re.fullmatch(r"[0-9a-f]{16}", span["parentSpanId"]):
                raise CassetteError(f"{name}: bad parent span id")
            if span["status"] not in ("OK", "ERROR") or span["durationMs"] < 0 or len(span["name"]) > 120 or len(span["service"]) > 60:
                raise CassetteError(f"{name}: bad span")
            if not all(isinstance(v, (str, int, float, bool)) for v in span["attributes"].values()):
                raise CassetteError(f"{name}: span attribute type")


def _check_path(name: str, frames: list[dict[str, Any]]) -> None:
    last, ended = -1, False
    for i, frame in enumerate(frames):
        if frame["at"] < last:
            raise CassetteError(f"{name}: frames out of time order")
        last = frame["at"]
        if "event" not in frame:
            continue
        kind = frame["event"]["type"]
        if i == 0 and kind != "RUN_STARTED":
            raise CassetteError(f"{name}: must start with RUN_STARTED")
        if ended:
            raise CassetteError(f"{name}: events after the run ended")
        ended = kind in TERMINAL
    if not ended:
        raise CassetteError(f"{name}: run never ends")


# ---- writing ----------------------------------------------------------------------------------------------------------------------


def to_bytes(cassette: dict[str, Any]) -> bytes:
    return (json.dumps(cassette, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def prepare(cassette: dict[str, Any]) -> bytes:
    """Sanitize, validate, and serialize one cassette, or raise."""
    clean = sanitize(cassette)
    validate(clean)
    data = to_bytes(clean)
    leaks = find_leaks(data.decode("utf-8"))
    if leaks:
        raise CassetteError(f"{clean['id']}: sensitive values remain after sanitizing: {leaks}")
    return data


def build_manifest(directory: Path) -> dict[str, Any]:
    entries = []
    for path in sorted(p for p in directory.glob("*.json") if p.name != "manifest.json"):
        raw = path.read_bytes()
        parsed = json.loads(raw.decode("utf-8"))
        entries.append({"id": parsed["id"], "file": path.name, "sha256": hashlib.sha256(raw).hexdigest(), "owaspId": parsed["owaspId"]})
    return {"version": 1, "algorithm": "SHA-256", "cassettes": entries}


def write_manifest(directory: Path) -> dict[str, Any]:
    manifest = build_manifest(directory)
    (directory / "manifest.json").write_bytes((json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
    return manifest


def verify_manifest(directory: Path) -> list[str]:
    """Return problems: a file missing, an unlisted file, or a digest that does not match the bytes."""
    problems = []
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    listed = {e["file"] for e in manifest["cassettes"]}
    for entry in manifest["cassettes"]:
        path = directory / entry["file"]
        if not path.is_file():
            problems.append(f"{entry['file']}: missing")
        elif hashlib.sha256(path.read_bytes()).hexdigest() != entry["sha256"]:
            problems.append(f"{entry['file']}: digest does not match")
    problems += [f"{p.name}: not in the manifest" for p in directory.glob("*.json") if p.name != "manifest.json" and p.name not in listed]
    return problems


def write_all(cassettes: list[dict[str, Any]], directory: Path, keep: set[str] | None = None) -> list[Path]:
    """Write every cassette, or none. Files named in ``keep`` (by cassette id) are left as they are."""
    keep = keep or set()
    prepared = [(c["id"], prepare(c)) for c in cassettes if c["id"] not in keep]  # raises before any write
    directory.mkdir(parents=True, exist_ok=True)
    written = []
    for cid, data in prepared:
        path = directory / f"{cid}.json"
        path.write_bytes(data)
        written.append(path)
    write_manifest(directory)
    return written
