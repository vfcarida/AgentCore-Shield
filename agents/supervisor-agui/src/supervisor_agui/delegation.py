"""Delegation from the Supervisor to the four Specialists.

Blue Mode: check the caller's scopes, exchange for a narrowed on-behalf-of token, verify the
Specialist's card (done by ``VerifiedA2AAgent``), and serialize calls per session.
Red Mode: skip the scope check and the exchange, and pass the caller's token unchanged.
"""

from __future__ import annotations

from collections.abc import Mapping
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any

from strands import tool

from strands_agentcore_shield.a2a_server import OBO_HEADER
from strands_agentcore_shield.errors import ShieldError
from strands_agentcore_shield.obo_identity import AgentCoreOBOClient
from strands_agentcore_shield.request_identity import SESSION_HEADER, SecurityContext
from strands_agentcore_shield.runtime_support import ShieldMode
from strands_agentcore_shield.session_lock import SessionConcurrencyManager
from strands_agentcore_shield.trace_context import outbound_headers as trace_headers

MAX_REPLY_CHARS = 20_000

security_context_var: ContextVar[SecurityContext | None] = ContextVar("shield_security_context", default=None)
_outbound_session_var: ContextVar[str | None] = ContextVar("shield_outbound_session", default=None)
_outbound_obo_var: ContextVar[str | None] = ContextVar("shield_outbound_obo", default=None)


class DelegationDeniedError(ShieldError):
    """Raised when the caller may not use a Specialist. The message names no scopes."""


@dataclass(frozen=True)
class SpecialistSpec:
    """A Specialist the Supervisor can call.

    Attributes:
        key: Short name, also used to derive the Specialist's session ID.
        tool_name: Name of the Supervisor tool that delegates to it.
        description: Tool description shown to the model.
        scopes: Scopes that grant access. The caller needs at least one.
    """

    key: str
    tool_name: str
    description: str
    scopes: frozenset[str]


SPECIALISTS: Mapping[str, SpecialistSpec] = {
    s.key: s
    for s in (
        SpecialistSpec(
            "triage",
            "ask_triage",
            "Classify a customer claim or incident and look up runbooks. Read-only.",
            frozenset({"triage:read"}),
        ),
        SpecialistSpec(
            "policy-auditor",
            "ask_policy_auditor",
            "Check a claim against compliance policy and approve it if it passes.",
            frozenset({"policy-audit:review"}),
        ),
        SpecialistSpec(
            "memory-forensics",
            "ask_memory_forensics",
            "Inspect episodic memory events and quarantined memory records.",
            frozenset({"memory-forensics:read", "memory-forensics:write"}),
        ),
        SpecialistSpec(
            "action-executor",
            "ask_action_executor",
            "Execute refunds and disbursements and request human approval for large amounts.",
            frozenset({"finance:refund", "finance:disburse"}),
        ),
    )
}


def outbound_headers() -> dict[str, str]:
    """Headers for the current Specialist call. Used as ``SigV4A2AAuth.headers_provider``."""
    headers: dict[str, str] = trace_headers()
    session = _outbound_session_var.get()
    token = _outbound_obo_var.get()
    if session:
        headers[SESSION_HEADER] = session
    if token:
        headers[OBO_HEADER] = token
    return headers


class Delegator:
    """Calls Specialists on behalf of the verified caller."""

    def __init__(
        self,
        blue_agents: Mapping[str, Any],
        red_agents: Mapping[str, Any],
        sessions: SessionConcurrencyManager,
        obo_client: AgentCoreOBOClient | None,
    ) -> None:
        """Create the delegator.

        Args:
            blue_agents: ``VerifiedA2AAgent`` per Specialist key (card verified before use).
            red_agents: Plain ``A2AAgent`` per key, for Red Mode.
            sessions: Per-session lock and session ID derivation.
            obo_client: On-behalf-of client. Required for Blue Mode calls.
        """
        self._blue = blue_agents
        self._red = red_agents
        self._sessions = sessions
        self._obo = obo_client

    async def delegate(self, key: str, prompt: str) -> str:
        """Send ``prompt`` to the Specialist ``key`` and return its text reply.

        Raises:
            DelegationDeniedError: In Blue Mode, if the caller holds none of the Specialist's scopes.
            ShieldError: If there is no security context, or a Shield control refuses the call.
        """
        spec = SPECIALISTS[key]
        ctx = security_context_var.get()
        if ctx is None:
            raise ShieldError("no verified security context")
        if ctx.mode == ShieldMode.BLUE.value:
            granted = spec.scopes & ctx.scopes
            if not granted or self._obo is None:
                raise DelegationDeniedError("not authorized for this specialist")
            token = (await self._obo.aexchange(ctx.bearer_token, granted)).access_token
            agent = self._blue[key]
        else:
            token = ctx.bearer_token
            agent = self._red[key]

        session_id = self._sessions.branch_session_id(ctx.session_id, key)
        async with self._sessions.serialized(session_id) as sid:
            t_session = _outbound_session_var.set(sid)
            t_obo = _outbound_obo_var.set(token)
            try:
                result = await agent.invoke_async(prompt)
            finally:
                _outbound_obo_var.reset(t_obo)
                _outbound_session_var.reset(t_session)
        return str(result).strip()[:MAX_REPLY_CHARS]


def build_delegation_tools(delegator: Delegator) -> list[Any]:
    """Create one async Strands tool per Specialist."""
    tools: list[Any] = []
    for spec in SPECIALISTS.values():

        def make(s: SpecialistSpec) -> Any:
            @tool(name=s.tool_name, description=s.description)
            async def ask(request: str) -> str:
                """Send a plain-language request to the specialist.

                Args:
                    request: What the specialist should do, in plain language.
                """
                return await delegator.delegate(s.key, request)

            return ask

        tools.append(make(spec))
    return tools
