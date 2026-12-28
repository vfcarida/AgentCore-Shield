"""The claim compliance check: Bedrock Guardrails with the Automated Reasoning refund policy.

``policy-auditor___check_claim_compliance`` runs here, behind the Gateway, so the policy auditor agent
holds no Bedrock permission and the text that is checked is the stored claim, not text the model wrote.

Environment: ``GUARDRAIL_ID`` and ``GUARDRAIL_VERSION``. Without both, the check is not configured
and the tool answers 503 (fail closed).
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

MAX_CLAIM_CHARS = 20_000

ComplianceCheck = Callable[[str], Mapping[str, Any]]


def findings_are_compliant(response: Mapping[str, Any]) -> bool:
    """Return True only if the response has Automated Reasoning findings and all are ``valid``.

    Every other finding type (``invalid``, ``satisfiable``, ``impossible``, ``translationAmbiguous``,
    ``tooComplex``, ``noTranslations``) and a response with no findings are not compliant.
    """
    findings: list[Mapping[str, Any]] = []
    for assessment in response.get("assessments", []) or []:
        ar = assessment.get("automatedReasoningPolicy") or {}
        findings.extend(f for f in ar.get("findings", []) or [] if isinstance(f, Mapping))
    return bool(findings) and all(set(f) == {"valid"} for f in findings)


def guardrail_check(env: Mapping[str, str], client_factory: Callable[[], Any]) -> ComplianceCheck | None:
    """Return a function that applies the configured guardrail to a text, or None if it is not configured."""
    guardrail_id, version = env.get("GUARDRAIL_ID", "").strip(), env.get("GUARDRAIL_VERSION", "").strip()
    if not guardrail_id or not version:
        return None
    client: list[Any] = []

    def check(text: str) -> Mapping[str, Any]:
        if not client:
            client.append(client_factory())
        response: Mapping[str, Any] = client[0].apply_guardrail(
            guardrailIdentifier=guardrail_id,
            guardrailVersion=version,
            source="OUTPUT",
            content=[{"text": {"text": text[:MAX_CLAIM_CHARS]}}],
        )
        return response

    return check
