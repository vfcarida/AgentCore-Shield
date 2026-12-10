"""A2A client that verifies the remote Agent Card before any message is sent.

Needs the ``agents`` extra (Strands with A2A support).
"""

from __future__ import annotations

from collections.abc import Collection

import httpx
from a2a.client import ClientConfig
from a2a.types import AgentCard
from strands.agent.a2a_agent import A2AAgent

from .a2a_card_jws import JWSAgentCardVerifier, fetch_verified_card
from .errors import AgentCardVerificationError
from .safe_input import Resolver

CARD_PATH = "/.well-known/agent-card.json"


class VerifiedA2AAgent(A2AAgent):
    """``A2AAgent`` that trusts a card only after its JWS verifies.

    The card is fetched once, verified, parsed, and cached. If verification fails,
    ``get_agent_card`` raises and Strands never sends a message to the remote agent.
    Use an HTTP client created by ``SigV4A2AAuth.create_async_client``.
    """

    def __init__(
        self,
        endpoint: str,
        *,
        verifier: JWSAgentCardVerifier,
        http_client: httpx.AsyncClient,
        name: str | None = None,
        timeout: int = 300,
        trusted_hosts: Collection[str] = (),
        resolver: Resolver | None = None,
    ) -> None:
        """Create the agent. ``endpoint`` is the remote base URL, for example a Runtime URL.

        ``trusted_hosts`` are the configured hosts that skip the DNS check on the card URL (for a Runtime,
        ``runtime_host(region)``). Any other host is resolved and refused if it is internal.
        """
        super().__init__(
            endpoint,
            name=name,
            timeout=timeout,
            client_config=ClientConfig(httpx_client=http_client),
        )
        self._verifier = verifier
        self._http = http_client
        self._trusted_hosts = frozenset(trusted_hosts)
        self._resolver = resolver

    async def get_agent_card(self) -> AgentCard:
        """Fetch, verify, parse, and cache the remote card.

        Raises:
            AgentCardVerificationError: If the card is unsigned, tampered, or cannot be parsed.
        """
        if self._agent_card is not None:
            return self._agent_card
        card_dict = await fetch_verified_card(
            self._http,
            self.endpoint.rstrip("/") + CARD_PATH,
            self._verifier,
            trusted_hosts=self._trusted_hosts,
            resolver=self._resolver,
        )
        try:
            card = AgentCard.model_validate(card_dict)
        except ValueError:
            raise AgentCardVerificationError("verified card is not a valid A2A card") from None
        self._agent_card = card
        if self.name is None:
            self.name = card.name
        if self.description is None:
            self.description = card.description
        return card
