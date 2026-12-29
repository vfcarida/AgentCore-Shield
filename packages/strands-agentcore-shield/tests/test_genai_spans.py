"""The GenAI spans that Strands emits for a Shield agent: names and gen_ai.* attributes as pinned, content redacted.

A real Strands ``Agent`` runs with a scripted model (no service is called) that asks for one tool and then answers.
The spans go to an in-memory exporter.
"""
from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

import pytest

pytest.importorskip("strands")

import strands.telemetry.tracer as strands_tracer
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from strands import Agent, tool
from strands.models import Model
from strands_agentcore_shield.trace_context import (
    GENAI_SEMCONV_OPT_IN,
    SEMCONV_ENV,
    ensure_genai_redaction,
)

SYSTEM_PROMPT = "You are the order desk. Secret routing hint: SYS-PROMPT-MARKER."
USER_PROMPT = "Look up order order-3001 for USER-PROMPT-MARKER."
TOOL_ARGUMENT = "order-3001-ARG-MARKER"
TOOL_RESULT = "TOOL-RESULT-MARKER: shipped"
ANSWER = "ANSWER-MARKER: the order shipped."
MARKERS = ("SYS-PROMPT-MARKER", "USER-PROMPT-MARKER", "ARG-MARKER", "TOOL-RESULT-MARKER", "ANSWER-MARKER")


class ScriptedModel(Model):
    """First turn: call ``lookup_order``. Second turn: answer. Streams Converse-shaped events."""

    def __init__(self) -> None:
        self.config: dict[str, Any] = {"model_id": "scripted-model"}
        self.turn = 0

    def update_config(self, **model_config: Any) -> None:
        self.config.update(model_config)

    def get_config(self) -> Any:
        return self.config

    async def structured_output(self, output_model: Any, prompt: Any, system_prompt: Any = None, **kwargs: Any) -> Any:
        raise RuntimeError("not used")
        yield  # pragma: no cover

    async def stream(self, messages: Any, tool_specs: Any = None, system_prompt: Any = None, **kwargs: Any) -> Any:
        self.turn += 1
        yield {"messageStart": {"role": "assistant"}}
        if self.turn == 1:
            yield {"contentBlockStart": {"start": {"toolUse": {"toolUseId": "call-1", "name": "lookup_order"}}}}
            yield {"contentBlockDelta": {"delta": {"toolUse": {"input": json.dumps({"order_id": TOOL_ARGUMENT})}}}}
            yield {"contentBlockStop": {}}
            yield {"messageStop": {"stopReason": "tool_use"}}
        else:
            yield {"contentBlockDelta": {"delta": {"text": ANSWER}}}
            yield {"contentBlockStop": {}}
            yield {"messageStop": {"stopReason": "end_turn"}}
        yield {"metadata": {"usage": {"inputTokens": 11, "outputTokens": 7, "totalTokens": 18}, "metrics": {"latencyMs": 1}}}


@tool
def lookup_order(order_id: str) -> str:
    """Look up one order by ID."""
    return TOOL_RESULT


def run_agent(monkeypatch: pytest.MonkeyPatch, opt_in: str | None) -> list[Any]:
    """Run one agent turn with ``OTEL_SEMCONV_STABILITY_OPT_IN`` set to ``opt_in`` and return the finished spans."""
    if opt_in is None:
        monkeypatch.delenv(SEMCONV_ENV, raising=False)
    else:
        monkeypatch.setenv(SEMCONV_ENV, opt_in)
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    monkeypatch.setattr(strands_tracer.trace_api, "get_tracer_provider", lambda: provider)
    monkeypatch.setattr(strands_tracer, "_tracer_instance", None)
    agent = Agent(model=ScriptedModel(), system_prompt=SYSTEM_PROMPT, tools=[lookup_order], name="shield-test-agent", callback_handler=None)
    result = agent(USER_PROMPT)
    assert ANSWER in str(result)
    return list(exporter.get_finished_spans())


def every_value(spans: list[Any]) -> Iterator[str]:
    for span in spans:
        yield span.name
        for value in (span.attributes or {}).values():
            yield str(value)
        for event in span.events:
            yield event.name
            for value in (event.attributes or {}).values():
                yield str(value)


@pytest.fixture
def pinned_spans(monkeypatch):
    return run_agent(monkeypatch, GENAI_SEMCONV_OPT_IN)


def by_operation(spans: list[Any], operation: str) -> list[Any]:
    return [s for s in spans if (s.attributes or {}).get("gen_ai.operation.name") == operation]


def test_the_agent_model_and_tool_spans_follow_the_pinned_conventions(pinned_spans):
    agent_spans = by_operation(pinned_spans, "invoke_agent")
    chat_spans = by_operation(pinned_spans, "chat")
    tool_spans = by_operation(pinned_spans, "execute_tool")
    assert [s.name for s in agent_spans] == ["invoke_agent shield-test-agent"]
    assert len(chat_spans) == 2
    assert [s.name for s in tool_spans] == ["execute_tool lookup_order"]

    agent_attrs = agent_spans[0].attributes
    assert agent_attrs["gen_ai.agent.name"] == "shield-test-agent"
    assert agent_attrs["gen_ai.request.model"] == "scripted-model"
    assert agent_attrs["gen_ai.provider.name"] == "strands-agents" and "gen_ai.system" not in agent_attrs
    chat_attrs = chat_spans[0].attributes
    assert chat_attrs["gen_ai.request.model"] == "scripted-model"
    assert chat_attrs["gen_ai.usage.input_tokens"] == 11 and chat_attrs["gen_ai.usage.output_tokens"] == 7
    tool_attrs = tool_spans[0].attributes
    assert tool_attrs["gen_ai.tool.name"] == "lookup_order" and tool_attrs["gen_ai.tool.call.id"] == "call-1"


def test_the_spans_share_one_trace_and_nest_under_the_agent_span(pinned_spans):
    assert len({s.context.trace_id for s in pinned_spans}) == 1
    root = by_operation(pinned_spans, "invoke_agent")[0]
    assert root.parent is None
    assert all(s.parent is not None for s in pinned_spans if s is not root)


def test_no_prompt_instruction_argument_result_or_answer_reaches_a_span(pinned_spans):
    values = list(every_value(pinned_spans))
    for marker in MARKERS:
        assert not any(marker in v for v in values), marker
    assert any(v == strands_tracer.REDACTED_VALUE for v in values), "the content attributes are present, redacted"


def test_without_the_pin_strands_records_the_content_in_clear_text(monkeypatch):
    """The reason for the pin: Strands 1.68 redacts nothing by default."""
    values = list(every_value(run_agent(monkeypatch, None)))
    assert any("USER-PROMPT-MARKER" in v for v in values)
    assert any("TOOL-RESULT-MARKER" in v for v in values)


def test_ensure_adds_the_tokens_that_are_missing_and_keeps_the_others():
    env: dict[str, str] = {}
    assert ensure_genai_redaction(env) == GENAI_SEMCONV_OPT_IN
    env = {SEMCONV_ENV: "gen_ai_tool_definitions"}
    assert ensure_genai_redaction(env) == "gen_ai_latest_experimental,gen_ai_tool_definitions,gen_ai_unredacted_attributes="
    env = {SEMCONV_ENV: GENAI_SEMCONV_OPT_IN}
    assert ensure_genai_redaction(env) == GENAI_SEMCONV_OPT_IN, "idempotent"


def test_an_explicit_operator_allow_list_is_kept():
    env = {SEMCONV_ENV: "gen_ai_latest_experimental, gen_ai_unredacted_attributes=gen_ai.output.*"}
    assert ensure_genai_redaction(env) == "gen_ai_latest_experimental,gen_ai_unredacted_attributes=gen_ai.output.*"


def test_ensure_writes_the_process_environment_by_default(monkeypatch):
    monkeypatch.delenv(SEMCONV_ENV, raising=False)
    ensure_genai_redaction()
    import os

    assert os.environ[SEMCONV_ENV] == GENAI_SEMCONV_OPT_IN
