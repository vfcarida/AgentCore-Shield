import pytest
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider

from strands_agentcore_shield.trace_context import (
    current_session_id,
    current_trace_id,
    extract,
    outbound_headers,
    session_scope,
)

TRACER = TracerProvider().get_tracer("shield-tests")
SESSION = "shield-sess-" + "a" * 64


def test_traceparent_and_session_baggage_flow_across_four_hops():
    """AG-UI client -> Supervisor -> Specialist (A2A) -> Gateway: one traceId, session.id in baggage."""
    with TRACER.start_as_current_span("agui-client") as client_span:
        client_trace = f"{client_span.get_span_context().trace_id:032x}"
        to_supervisor = outbound_headers()
    assert to_supervisor["traceparent"].split("-")[1] == client_trace

    with session_scope(SESSION, to_supervisor), TRACER.start_as_current_span("supervisor"):
        assert current_trace_id() == client_trace and current_session_id() == SESSION
        to_specialist = outbound_headers()
    assert "session.id=" in to_specialist["baggage"]

    child_session = "shield-sess-" + "b" * 64  # the specialist's derived runtime session
    with session_scope(child_session, to_specialist), TRACER.start_as_current_span("specialist"):
        assert current_trace_id() == client_trace and current_session_id() == child_session
        to_gateway = outbound_headers()
    ctx = extract(to_gateway)
    assert f"{trace.get_current_span(ctx).get_span_context().trace_id:032x}" == client_trace
    assert current_session_id(ctx) == child_session


def test_the_verified_session_wins_over_a_forged_baggage_value():
    forged = {"baggage": "session.id=someone-elses-session", "traceparent": "00-" + "1" * 32 + "-" + "2" * 16 + "-01"}
    with session_scope(SESSION, forged):
        assert current_session_id() == SESSION
        assert current_trace_id() == "1" * 32


def test_session_attribute_is_set_on_the_entry_span():
    provider = TracerProvider()
    tracer = provider.get_tracer("t")
    with tracer.start_as_current_span("entry") as span, session_scope(SESSION):
        pass
    assert span.attributes["session.id"] == SESSION


@pytest.mark.parametrize("bad", ["", "a b", "a;b", "a,b=c", "x" * 300, None])
def test_unsafe_session_ids_are_refused(bad):
    with pytest.raises(ValueError):
        with session_scope(bad):  # type: ignore[arg-type]
            pass


def test_scope_is_restored_and_header_names_are_case_insensitive():
    with session_scope(SESSION, {"TraceParent": "00-" + "3" * 32 + "-" + "4" * 16 + "-01"}):
        assert current_trace_id() == "3" * 32
    assert current_session_id() is None and current_trace_id() is None
    assert outbound_headers() == {}


def test_only_propagation_headers_are_emitted():
    with TRACER.start_as_current_span("x"), session_scope(SESSION):
        assert set(outbound_headers()) <= {"traceparent", "tracestate", "baggage"}
