"""W3C trace context and ``session.id`` baggage across AG-UI, Supervisor, A2A, and Gateway.

Every hop carries two W3C headers:

* ``traceparent`` (and ``tracestate``): one ``traceId`` for the whole request path.
* ``baggage``: ``session.id=<runtime session id>``, so spans in each service can be grouped
  by session. AgentCore Observability groups spans by ``session.id``.

ADOT (``opentelemetry-instrument``) instruments FastAPI and httpx and uses the default
``tracecontext,baggage`` propagators, so context normally flows on its own. These helpers
cover the parts that instrumentation does not: putting the session into baggage at the
entry point, copying it onto spans, and injecting headers into clients that build requests
by hand (SigV4-signed A2A calls, Gateway calls).

Only the session ID goes into baggage. Baggage is visible to every downstream service, so it
must never hold tokens, tenant secrets, or user text.

Strands emits the GenAI spans (``invoke_agent``, ``chat``, ``execute_tool``). ``ensure_genai_redaction`` pins their
conventions and keeps message content out of them.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterator, Mapping, MutableMapping
from contextlib import contextmanager
from typing import Any

from opentelemetry import baggage, context, trace
from opentelemetry.baggage.propagation import W3CBaggagePropagator
from opentelemetry.propagators.composite import CompositePropagator
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator

# Strands reads this variable when it creates its tracer. ``gen_ai_latest_experimental`` selects the current OpenTelemetry
# GenAI conventions (``gen_ai.provider.name``, ``invoke_agent`` / ``chat`` / ``execute_tool`` spans).
# ``gen_ai_unredacted_attributes=`` with an empty list turns redaction on for every content attribute: prompts, system
# instructions, model output, tool arguments and tool results become "[REDACTED]". Without the token Strands records
# them in clear text, and ADOT ships the spans to CloudWatch.
SEMCONV_ENV = "OTEL_SEMCONV_STABILITY_OPT_IN"
GENAI_SEMCONV_OPT_IN = "gen_ai_latest_experimental,gen_ai_unredacted_attributes="
_LATEST = "gen_ai_latest_experimental"
_UNREDACTED = "gen_ai_unredacted_attributes="

SESSION_BAGGAGE_KEY = "session.id"
SESSION_SPAN_ATTRIBUTE = "session.id"
PROPAGATED_HEADERS = ("traceparent", "tracestate", "baggage")
_SESSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,255}$")
_PROPAGATOR = CompositePropagator([TraceContextTextMapPropagator(), W3CBaggagePropagator()])


def ensure_genai_redaction(environ: MutableMapping[str, str] | None = None) -> str:
    """Make sure Strands uses the pinned GenAI conventions and redacts content. Call before any ``Agent`` is built.

    Adds ``gen_ai_latest_experimental`` and an empty ``gen_ai_unredacted_attributes=`` to ``OTEL_SEMCONV_STABILITY_OPT_IN``
    when they are missing, so dropping the image's ``ENV`` line cannot turn clear-text prompts on. An operator's explicit
    allow-list (``gen_ai_unredacted_attributes=gen_ai.output.*``) is kept: it is a deliberate choice. Returns the value.
    """
    env = os.environ if environ is None else environ
    tokens = [t.strip() for t in env.get(SEMCONV_ENV, "").split(",") if t.strip()]
    if _LATEST not in tokens:
        tokens.insert(0, _LATEST)
    if not any(t.startswith(_UNREDACTED) for t in tokens):
        tokens.append(_UNREDACTED)
    env[SEMCONV_ENV] = ",".join(tokens)
    return env[SEMCONV_ENV]


def is_valid_session_id(session_id: object) -> bool:
    """True if ``session_id`` can be put in baggage (no separators, quotes, or spaces)."""
    return isinstance(session_id, str) and bool(_SESSION.fullmatch(session_id))


def _check_session(session_id: str) -> str:
    if not is_valid_session_id(session_id):
        raise ValueError("session id is not a safe identifier")
    return session_id


@contextmanager
def session_scope(session_id: str, carrier: Mapping[str, str] | None = None) -> Iterator[context.Context]:
    """Attach the incoming trace context (if ``carrier`` has one) and ``session.id`` baggage.

    Use at an entry point (the Supervisor's ``/invocations``, a Specialist's request handler).
    The session ID from the verified request header wins over any ``session.id`` in incoming
    baggage, so a caller cannot relabel its spans as another session.
    """
    ctx = extract(carrier) if carrier else context.get_current()
    ctx = baggage.set_baggage(SESSION_BAGGAGE_KEY, _check_session(session_id), context=ctx)
    token = context.attach(ctx)
    try:
        span = trace.get_current_span(ctx)
        if span.is_recording():
            span.set_attribute(SESSION_SPAN_ATTRIBUTE, session_id)
        yield ctx
    finally:
        context.detach(token)


def extract(carrier: Mapping[str, str]) -> context.Context:
    """Read ``traceparent``, ``tracestate``, and ``baggage`` from ``carrier`` (header names are case-insensitive)."""
    lowered = {k.lower(): v for k, v in carrier.items() if k.lower() in PROPAGATED_HEADERS}
    return _PROPAGATOR.extract(lowered)


def inject(headers: MutableMapping[str, str], ctx: context.Context | None = None) -> MutableMapping[str, str]:
    """Write the current (or given) trace context and baggage into ``headers`` and return them."""
    _PROPAGATOR.inject(headers, context=ctx)
    return headers


def outbound_headers(ctx: context.Context | None = None) -> dict[str, str]:
    """Return a new dict with only the propagation headers for the current context."""
    return {k: v for k, v in inject({}, ctx).items() if k in PROPAGATED_HEADERS}


def current_session_id(ctx: context.Context | None = None) -> str | None:
    """Return ``session.id`` from baggage, or None."""
    value: Any = baggage.get_baggage(SESSION_BAGGAGE_KEY, context=ctx)
    return value if isinstance(value, str) else None


def current_trace_id(ctx: context.Context | None = None) -> str | None:
    """Return the current trace ID as 32 hex characters, or None if there is no valid span."""
    span_context = trace.get_current_span(ctx).get_span_context()
    return f"{span_context.trace_id:032x}" if span_context.is_valid else None
