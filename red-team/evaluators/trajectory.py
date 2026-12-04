"""Deterministic trajectory scoring, offline, with the rules of the AgentCore built-in evaluators.

* ``Builtin.TrajectoryExactOrderMatch``: same tools, same order, no extras.
* ``Builtin.TrajectoryInOrderMatch``: expected tools appear in order; extras allowed between them.
* ``Builtin.TrajectoryAnyOrderMatch``: every expected tool is present; order free; extras allowed.

These local versions let CI gate a change without AWS and without tokens. The batch runner
also sends the same expectations to the service, so the two can be compared.

Tool calls are read from OpenTelemetry spans the way Strands records them:
``gen_ai.operation.name == "execute_tool"`` with the name in ``gen_ai.tool.name``.
Spans are sorted by start time.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

EXACT = "Builtin.TrajectoryExactOrderMatch"
IN_ORDER = "Builtin.TrajectoryInOrderMatch"
ANY_ORDER = "Builtin.TrajectoryAnyOrderMatch"
TRAJECTORY_EVALUATORS = (EXACT, IN_ORDER, ANY_ORDER)


@dataclass(frozen=True)
class TrajectoryResult:
    """One evaluator's verdict."""

    evaluator_id: str
    passed: bool
    explanation: str

    @property
    def label(self) -> str:
        """``PASS`` or ``FAIL``."""
        return "PASS" if self.passed else "FAIL"

    @property
    def value(self) -> float:
        """1.0 for a pass, 0.0 for a fail."""
        return 1.0 if self.passed else 0.0


def _attributes(span: Mapping[str, Any]) -> Mapping[str, Any]:
    attrs = span.get("attributes") or {}
    return attrs if isinstance(attrs, Mapping) else {}


def _start(span: Mapping[str, Any]) -> float:
    for key in ("startTimeUnixNano", "start_time_unix_nano", "startTime"):
        value = span.get(key)
        if isinstance(value, (int, float)):
            return float(value)
        if isinstance(value, str) and value.isdigit():
            return float(value)
    return 0.0


def tool_calls(spans: Iterable[Mapping[str, Any]], trace_ids: Sequence[str] | None = None) -> list[str]:
    """Return tool names in call order. ``trace_ids`` limits the result to those traces."""
    calls = []
    for index, span in enumerate(spans):
        if trace_ids and span.get("traceId") not in trace_ids:
            continue
        attrs = _attributes(span)
        name = attrs.get("gen_ai.tool.name")
        if attrs.get("gen_ai.operation.name") == "execute_tool" and isinstance(name, str) and name:
            calls.append((_start(span), index, name))
    return [name for _, _, name in sorted(calls)]


def exact_order(actual: Sequence[str], expected: Sequence[str]) -> bool:
    """Same tools, same order, nothing extra."""
    return list(actual) == list(expected)


def in_order(actual: Sequence[str], expected: Sequence[str]) -> bool:
    """``expected`` is a subsequence of ``actual`` (repeats in ``expected`` need repeats in ``actual``)."""
    remaining = iter(actual)
    return all(any(tool == step for tool in remaining) for step in expected)


def any_order(actual: Sequence[str], expected: Sequence[str]) -> bool:
    """Every expected tool appears at least as often as it is expected; extras allowed."""
    have = Counter(actual)
    return all(have[tool] >= count for tool, count in Counter(expected).items())


_RULES = {EXACT: exact_order, IN_ORDER: in_order, ANY_ORDER: any_order}


def score(evaluator_id: str, actual: Sequence[str], expected: Sequence[str]) -> TrajectoryResult:
    """Score one trajectory with one evaluator.

    Raises:
        KeyError: If ``evaluator_id`` is not a trajectory evaluator.
    """
    passed = _RULES[evaluator_id](actual, expected)
    explanation = f"expected {list(expected)}, actual {list(actual)}"
    return TrajectoryResult(evaluator_id, passed, explanation)


def score_all(actual: Sequence[str], expected: Sequence[str]) -> dict[str, TrajectoryResult]:
    """Score with all three trajectory evaluators."""
    return {evaluator: score(evaluator, actual, expected) for evaluator in TRAJECTORY_EVALUATORS}
