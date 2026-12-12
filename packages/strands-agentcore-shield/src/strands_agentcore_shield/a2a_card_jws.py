"""Signed A2A Agent Cards: JCS (RFC 8785) canonicalization plus JWS (RFC 7515) ES256.

The signature covers the JCS form of the card without its ``signatures`` member. Any
change to any field, including skill metadata, invalidates it. Verification fails
closed: every problem raises ``AgentCardVerificationError``.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Collection, Mapping, MutableMapping
from typing import Any, Protocol
from urllib.parse import urlsplit

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

from .errors import AgentCardVerificationError, CanonicalizationError, EndpointNotAllowedError
from .jcs import canonicalize
from .safe_input import DnsCache, Resolver, UnsafeInputError, resolve_and_check, validate_safe_url

SIGNATURES_FIELD = "signatures"
ALG = "ES256"
_COORD_BYTES = 32


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    if not isinstance(text, str) or not text.isascii():
        raise AgentCardVerificationError("malformed base64url")
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except ValueError as exc:
        raise AgentCardVerificationError("malformed base64url") from exc
    if _b64u(raw) != text:  # reject non-canonical encodings
        raise AgentCardVerificationError("non-canonical base64url")
    return raw


def der_to_raw(der: bytes) -> bytes:
    """Convert a DER ECDSA signature to the raw ``R || S`` form JWS uses."""
    r, s = decode_dss_signature(der)
    return r.to_bytes(_COORD_BYTES, "big") + s.to_bytes(_COORD_BYTES, "big")


def raw_to_der(raw: bytes) -> bytes:
    """Convert a raw ``R || S`` signature to DER."""
    if len(raw) != 2 * _COORD_BYTES:
        raise AgentCardVerificationError("bad signature length")
    return encode_dss_signature(
        int.from_bytes(raw[:_COORD_BYTES], "big"), int.from_bytes(raw[_COORD_BYTES:], "big")
    )


class CardSigner(Protocol):
    """A signing backend. ``sign`` returns a raw ``R || S`` ES256 signature."""

    kid: str

    def sign(self, signing_input: bytes) -> bytes:
        """Sign ``signing_input`` and return 64 raw bytes."""
        ...


class LocalES256Signer:
    """ES256 signer backed by a local private key. Use for tests and local development."""

    def __init__(self, private_key: ec.EllipticCurvePrivateKey, kid: str) -> None:
        """Create a signer. The key must be on curve P-256."""
        if not isinstance(private_key.curve, ec.SECP256R1):
            raise ValueError("ES256 requires curve P-256")  # noqa: TRY004 - a wrong value, and callers catch ValueError
        self._key = private_key
        self.kid = kid

    @classmethod
    def generate(cls, kid: str) -> LocalES256Signer:
        """Create a signer with a fresh P-256 key."""
        return cls(ec.generate_private_key(ec.SECP256R1()), kid)

    @property
    def public_key(self) -> ec.EllipticCurvePublicKey:
        """The matching public key."""
        return self._key.public_key()

    def sign(self, signing_input: bytes) -> bytes:
        """Sign with ECDSA P-256 and SHA-256."""
        return der_to_raw(self._key.sign(signing_input, ec.ECDSA(hashes.SHA256())))


class KmsES256Signer:
    """ES256 signer backed by an AWS KMS ``ECC_NIST_P256`` key (``SIGN_VERIFY``)."""

    def __init__(self, kms_client: Any, key_id: str, kid: str) -> None:
        """Create a signer. ``kms_client`` is a boto3 KMS client."""
        self._client = kms_client
        self._key_id = key_id
        self.kid = kid

    def sign(self, signing_input: bytes) -> bytes:
        """Call ``kms:Sign`` with ``ECDSA_SHA_256`` and convert the DER result."""
        response = self._client.sign(
            KeyId=self._key_id,
            Message=signing_input,
            MessageType="RAW",
            SigningAlgorithm="ECDSA_SHA_256",
        )
        return der_to_raw(response["Signature"])


def public_key_from_kms(kms_client: Any, key_id: str) -> ec.EllipticCurvePublicKey:
    """Fetch a KMS key's public key once, so verification needs no KMS call."""
    der = kms_client.get_public_key(KeyId=key_id)["PublicKey"]
    key = serialization.load_der_public_key(der)
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise AgentCardVerificationError("KMS key is not a P-256 key")
    return key


def _card_without_signatures(card: Mapping[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in card.items() if k != SIGNATURES_FIELD}


def _signing_input(protected_b64: str, card: Mapping[str, Any]) -> bytes:
    payload = canonicalize(_card_without_signatures(card))
    return f"{protected_b64}.{_b64u(payload)}".encode("ascii")


class JWSAgentCardSigner:
    """Attach a detached-payload JWS (ES256) to an Agent Card."""

    def __init__(self, backend: CardSigner) -> None:
        """Create a signer that uses ``backend`` for the signature."""
        self._backend = backend

    def sign(self, card: Mapping[str, Any]) -> dict[str, Any]:
        """Return a copy of ``card`` with one entry in ``signatures``.

        Existing signatures are replaced. Raises ``CanonicalizationError`` for values
        outside the JSON data model.
        """
        protected = _b64u(
            json.dumps(
                {"alg": ALG, "kid": self._backend.kid, "typ": "JOSE"}, separators=(",", ":")
            ).encode("ascii")
        )
        signature = self._backend.sign(_signing_input(protected, card))
        signed = _card_without_signatures(card)
        signed[SIGNATURES_FIELD] = [{"protected": protected, "signature": _b64u(signature)}]
        return signed


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise AgentCardVerificationError("duplicate key in card")
        result[key] = value
    return result


def _reject_constant(name: str) -> Any:
    raise AgentCardVerificationError("non-finite number in card")


class JWSAgentCardVerifier:
    """Verify signed Agent Cards against a set of trusted public keys."""

    def __init__(self, trusted_keys: Mapping[str, ec.EllipticCurvePublicKey]) -> None:
        """Create a verifier. ``trusted_keys`` maps ``kid`` to a P-256 public key."""
        if not trusted_keys:
            raise AgentCardVerificationError("no trusted keys configured")
        self._keys = dict(trusted_keys)

    def verify(self, card: Mapping[str, Any]) -> None:
        """Return None if at least one signature is valid for a trusted ``kid``.

        Raises:
            AgentCardVerificationError: On any failure, including unexpected errors.
        """
        try:
            self._verify(card)
        except AgentCardVerificationError:
            raise
        except (CanonicalizationError, ValueError, TypeError, KeyError, AttributeError) as exc:
            raise AgentCardVerificationError("card could not be verified") from exc

    def verify_bytes(self, raw: bytes) -> dict[str, Any]:
        """Strictly parse ``raw`` JSON, verify it, and return the verified card."""
        try:
            parsed = json.loads(
                raw.decode("utf-8"),
                object_pairs_hook=_reject_duplicate_keys,
                parse_constant=_reject_constant,
            )
        except AgentCardVerificationError:
            raise
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            raise AgentCardVerificationError("card is not valid JSON") from exc
        if not isinstance(parsed, dict):
            raise AgentCardVerificationError("card must be a JSON object")
        self.verify(parsed)
        return parsed

    def _verify(self, card: Mapping[str, Any]) -> None:
        signatures = card.get(SIGNATURES_FIELD)
        if not isinstance(signatures, list) or not signatures:
            raise AgentCardVerificationError("card is not signed")
        for entry in signatures:
            if self._entry_valid(card, entry):
                return
        raise AgentCardVerificationError("no valid signature from a trusted key")

    def _entry_valid(self, card: Mapping[str, Any], entry: Any) -> bool:
        if not isinstance(entry, dict):
            return False
        try:
            protected_b64 = entry["protected"]
            header = json.loads(_b64u_decode(protected_b64), object_pairs_hook=_reject_duplicate_keys)
            if not isinstance(header, dict) or header.get("alg") != ALG:
                return False
            key = self._keys.get(header.get("kid"))  # type: ignore[arg-type]
            if key is None:
                return False
            raw_sig = _b64u_decode(entry["signature"])
            key.verify(
                raw_to_der(raw_sig), _signing_input(protected_b64, card), ec.ECDSA(hashes.SHA256())
            )
            return True
        except (AgentCardVerificationError, InvalidSignature, KeyError, TypeError, ValueError):
            return False


async def fetch_verified_card(
    client: httpx.AsyncClient,
    url: str,
    verifier: JWSAgentCardVerifier,
    *,
    trusted_hosts: Collection[str] = (),
    resolver: Resolver | None = None,
    cache: DnsCache | None = None,
) -> dict[str, Any]:
    """Fetch an Agent Card and verify it. Returns the card only if verification succeeds.

    Use this before any A2A RPC, so a tampered card never reaches dispatch.

    The URL can come from a registry record or another party, so it is checked before the request:
    it must be a safe https URL, and unless its host is in ``trusted_hosts`` the host is resolved
    and refused if any of its addresses is internal (``resolve_and_check``; DNS errors and timeouts
    refuse too). ``trusted_hosts`` are hosts you configured, such as the AgentCore Runtime host; they
    skip the lookup, because a Runtime reached through PrivateLink legitimately resolves to a private
    address. For any other host the request connects to a checked address, not to the name: the URL
    carries the IP, the ``Host`` header and the TLS server name stay the original host, so a second DNS
    answer cannot redirect the request after the check (DNS rebinding). The certificate is still
    verified against the host name. A client with its own transport or proxy settings that ignores
    ``sni_hostname`` would verify against the IP; use a plain client for untrusted hosts. Filtering
    egress at the network layer is still a good second layer.

    Raises:
        EndpointNotAllowedError: If the URL or its host is not allowed.
        AgentCardVerificationError: If the card does not verify.
    """
    addresses: tuple[str, ...] = ()
    try:
        validate_safe_url(url)
        host = (urlsplit(url).hostname or "").lower()
        if host not in {h.lower() for h in trusted_hosts}:
            check = await resolve_and_check(url, resolver=resolver, cache=cache)
            if not check.allowed:
                raise EndpointNotAllowedError(f"agent card host is not allowed ({check.reason})")
            addresses = check.addresses
    except (UnsafeInputError, ValueError):
        raise EndpointNotAllowedError("agent card URL is not a safe https URL") from None
    if not addresses:
        response = await client.get(url, follow_redirects=False)
    else:
        response = await _get_pinned(client, url, addresses)
    response.raise_for_status()
    return verifier.verify_bytes(response.content)


async def _get_pinned(client: httpx.AsyncClient, url: str, addresses: tuple[str, ...]) -> httpx.Response:
    """GET ``url`` through a checked address. Tries the addresses in order; only a connection failure moves on."""
    parts = urlsplit(url)
    name = parts.hostname or ""
    port = f":{parts.port}" if parts.port else ""
    last: Exception | None = None
    for address in addresses:
        literal = f"[{address}]" if ":" in address else address
        if literal.strip("[]") == name:  # the URL already names this IP
            return await client.get(url, follow_redirects=False)
        pinned = parts._replace(netloc=f"{literal}{port}").geturl()
        try:
            return await client.get(
                pinned,
                headers={"Host": f"{name}{port}"},
                extensions={"sni_hostname": name},
                follow_redirects=False,
            )
        except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
            last = exc
    raise last if last is not None else EndpointNotAllowedError("agent card host has no usable address")


def strip_signatures(card: MutableMapping[str, Any]) -> dict[str, Any]:
    """Return a copy of ``card`` without the ``signatures`` member."""
    return _card_without_signatures(card)
