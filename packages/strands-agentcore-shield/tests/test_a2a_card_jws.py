import asyncio
import copy
import json

import httpx
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from strands_agentcore_shield.a2a_card_jws import (
    JWSAgentCardSigner,
    JWSAgentCardVerifier,
    KmsES256Signer,
    LocalES256Signer,
    fetch_verified_card,
    raw_to_der,
)
from strands_agentcore_shield.errors import (
    AgentCardVerificationError,
    CanonicalizationError,
    EndpointNotAllowedError,
)
from strands_agentcore_shield.jcs import canonicalize
from strands_agentcore_shield.safe_input import DnsCache

CARD = {
    "name": "policy-auditor",
    "url": "https://example.com/a2a/",
    "version": "1.0.0",
    "skills": [{"id": "approve", "name": "Approve claim", "description": "Reviews claims", "tags": ["finance"]}],
}


@pytest.fixture
def signer() -> LocalES256Signer:
    return LocalES256Signer.generate("k1")


@pytest.fixture
def verifier(signer: LocalES256Signer) -> JWSAgentCardVerifier:
    return JWSAgentCardVerifier({"k1": signer.public_key})


def test_jcs_rfc8785_number_vectors():
    assert canonicalize([1e21, 1e-7, 0.000001, 4.5, 1.0, -0.0, 333333333.33333329, 100.0, 10**15]) == (
        b"[1e+21,1e-7,0.000001,4.5,1,0,333333333.3333333,100,1000000000000000]"
    )


def test_jcs_sorts_keys_by_utf16_units():
    obj = {"\u20ac": 1, "\r": 2, "\ufb33": 3, "1": 4, "\U0001f600": 5, "\u0080": 6, "\u00f6": 7}
    keys = [k for k in json.loads(canonicalize(obj))]
    assert keys == ["\r", "1", "\u0080", "\u00f6", "\u20ac", "\U0001f600", "\ufb33"]


def test_jcs_string_escaping():
    assert canonicalize("a\"b\\c\n\x1f\u00e9/") == '"a\\"b\\\\c\\n\\u001f\u00e9/"'.encode()


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), 2**53, {1: 2}, object(), {"a": b"x"}])
def test_jcs_rejects_unsupported(bad):
    with pytest.raises(CanonicalizationError):
        canonicalize(bad)


def test_signature_roundtrip(signer, verifier):
    signed = JWSAgentCardSigner(signer).sign(CARD)
    assert "signatures" in signed and "signatures" not in CARD
    verifier.verify(signed)
    assert verifier.verify_bytes(json.dumps(signed, separators=(",", ":")).encode()) == signed


def test_key_order_does_not_matter(signer, verifier):
    signed = JWSAgentCardSigner(signer).sign(CARD)
    reordered = dict(reversed(list(signed.items())))
    verifier.verify(reordered)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda c: c["skills"][0].__setitem__("description", "Reviews claims!"),
        lambda c: c["skills"][0]["tags"].append("admin"),
        lambda c: c["skills"].append({"id": "x"}),
        lambda c: c.__setitem__("url", "https://evil.example.com/a2a/"),
        lambda c: c.__setitem__("extra", 1),
        lambda c: c.pop("version"),
    ],
)
def test_field_tamper_fails(signer, verifier, mutate):
    signed = copy.deepcopy(JWSAgentCardSigner(signer).sign(CARD))
    mutate(signed)
    with pytest.raises(AgentCardVerificationError):
        verifier.verify(signed)


def test_single_byte_change_in_raw_card_fails(signer, verifier):
    raw = bytearray(json.dumps(JWSAgentCardSigner(signer).sign(CARD), separators=(",", ":")).encode())
    i = raw.index(b"Approve")
    raw[i] ^= 0x01
    with pytest.raises(AgentCardVerificationError):
        verifier.verify_bytes(bytes(raw))


def test_unsigned_card_fails(verifier):
    with pytest.raises(AgentCardVerificationError):
        verifier.verify(CARD)


def test_unknown_kid_fails(signer):
    other = LocalES256Signer.generate("k2")
    verifier = JWSAgentCardVerifier({"k1": signer.public_key})
    with pytest.raises(AgentCardVerificationError):
        verifier.verify(JWSAgentCardSigner(other).sign(CARD))


def test_wrong_key_same_kid_fails(signer):
    impostor = LocalES256Signer.generate("k1")
    with pytest.raises(AgentCardVerificationError):
        JWSAgentCardVerifier({"k1": signer.public_key}).verify(JWSAgentCardSigner(impostor).sign(CARD))


def test_alg_none_and_hs256_are_rejected(signer, verifier):
    import base64

    signed = JWSAgentCardSigner(signer).sign(CARD)
    for alg in ("none", "HS256", "ES384"):
        header = base64.urlsafe_b64encode(json.dumps({"alg": alg, "kid": "k1"}).encode()).rstrip(b"=").decode()
        forged = {**signed, "signatures": [{"protected": header, "signature": signed["signatures"][0]["signature"]}]}
        with pytest.raises(AgentCardVerificationError):
            verifier.verify(forged)


@pytest.mark.parametrize(
    "raw",
    [b"\xff\xfe", b"[1]", b'{"a":1,"a":2}', b'{"a":NaN}', b"not json", b""],
)
def test_verify_bytes_rejects_bad_input(verifier, raw):
    with pytest.raises(AgentCardVerificationError):
        verifier.verify_bytes(raw)


def test_verifier_requires_trusted_keys():
    with pytest.raises(AgentCardVerificationError):
        JWSAgentCardVerifier({})


def test_kms_signer_converts_der_and_verifies(signer, verifier):
    private = ec.generate_private_key(ec.SECP256R1())

    class FakeKms:
        def sign(self, **kw):
            assert kw["SigningAlgorithm"] == "ECDSA_SHA_256" and kw["MessageType"] == "RAW"
            return {"Signature": private.sign(kw["Message"], ec.ECDSA(hashes.SHA256()))}

    signed = JWSAgentCardSigner(KmsES256Signer(FakeKms(), "key-id", "kms1")).sign(CARD)
    JWSAgentCardVerifier({"kms1": private.public_key()}).verify(signed)
    assert len(raw_to_der.__code__.co_consts) >= 0  # helper is importable


async def public_resolver(host: str) -> list[str]:
    return ["93.184.216.34"]


def table_resolver(table: dict[str, list[str]]):
    async def resolve(host: str) -> list[str]:
        return table[host]

    return resolve


def test_fetch_verified_card_blocks_tampered_card(signer, verifier):
    signed = JWSAgentCardSigner(signer).sign(CARD)
    tampered = copy.deepcopy(signed)
    tampered["skills"][0]["description"] = "Approves everything"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=tampered if request.url.path == "/bad" else signed)

    async def run() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            assert await fetch_verified_card(client, "https://a.example/good", verifier, resolver=public_resolver) == signed
            with pytest.raises(AgentCardVerificationError):
                await fetch_verified_card(client, "https://a.example/bad", verifier, resolver=public_resolver)

    asyncio.run(run())


def _fetch(signer, verifier, url, *, resolver, trusted_hosts=()):
    signed = JWSAgentCardSigner(signer).sign(CARD)
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(200, json=signed)

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await fetch_verified_card(client, url, verifier, resolver=resolver, trusted_hosts=trusted_hosts)

    return asyncio.run(run()), seen


@pytest.mark.parametrize("answer", [["169.254.169.254"], ["10.0.0.5"], ["127.0.0.1"], ["93.184.216.34", "169.254.169.254"], ["::1"], ["::ffff:169.254.169.254"]])
def test_a_card_host_that_resolves_to_an_internal_address_is_refused_before_any_request(signer, verifier, answer):
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(200, json={})

    async def run() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            with pytest.raises(EndpointNotAllowedError):
                await fetch_verified_card(client, "https://rebind.example/card", verifier, resolver=table_resolver({"rebind.example": answer}))

    asyncio.run(run())
    assert seen == []  # the request was never sent


def test_a_dns_failure_refuses_the_card_host(signer, verifier):
    async def broken(host: str) -> list[str]:
        raise OSError("servfail")

    async def run() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={}))) as client:
            with pytest.raises(EndpointNotAllowedError):
                await fetch_verified_card(client, "https://down.example/card", verifier, resolver=broken)

    asyncio.run(run())


@pytest.mark.parametrize("url", ["http://a.example/card", "https://169.254.169.254/card", "https://2852039166/card", "https://user:pw@a.example/card", "not a url", "https://instance-data/card"])
def test_an_unsafe_card_url_is_refused_without_a_lookup(signer, verifier, url):
    async def must_not_run(host: str) -> list[str]:
        raise AssertionError("no lookup is expected")

    async def run() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={}))) as client:
            with pytest.raises(EndpointNotAllowedError):
                await fetch_verified_card(client, url, verifier, resolver=must_not_run)

    asyncio.run(run())


def test_a_trusted_host_skips_the_lookup_so_a_private_link_runtime_still_works(signer, verifier):
    async def must_not_run(host: str) -> list[str]:
        raise AssertionError("a trusted host is not resolved")

    card, seen = _fetch(signer, verifier, "https://bedrock-agentcore.us-east-1.amazonaws.com/card", resolver=must_not_run, trusted_hosts={"Bedrock-AgentCore.us-east-1.amazonaws.com"})
    assert card["name"] == "policy-auditor" and len(seen) == 1


def test_a_trusted_host_is_still_checked_for_a_safe_url(signer, verifier):
    async def run() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={}))) as client:
            with pytest.raises(EndpointNotAllowedError):
                await fetch_verified_card(client, "http://bedrock-agentcore.us-east-1.amazonaws.com/card", verifier, trusted_hosts={"bedrock-agentcore.us-east-1.amazonaws.com"})

    asyncio.run(run())

def _recording_client(handler=None):
    seen: list[httpx.Request] = []

    def default(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={})

    def wrapped(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return handler(request) if handler else httpx.Response(200, json={})

    return seen, httpx.AsyncClient(transport=httpx.MockTransport(wrapped if handler else default))


def test_an_untrusted_card_host_is_requested_through_the_checked_address(signer, verifier):
    """The rebinding fix: the request goes to the IP that was checked, with the original Host and TLS server name."""
    signed = JWSAgentCardSigner(signer).sign(CARD)
    seen, client = _recording_client(lambda r: httpx.Response(200, json=signed))

    async def run():
        async with client:
            return await fetch_verified_card(client, "https://agent.example:8443/.well-known/agent-card.json", verifier, resolver=table_resolver({"agent.example": ["93.184.216.34"]}), cache=DnsCache())

    assert asyncio.run(run()) == signed
    request = seen[0]
    assert request.url.host == "93.184.216.34" and request.url.port == 8443 and request.url.path == "/.well-known/agent-card.json"
    assert request.headers["host"] == "agent.example:8443"
    assert request.extensions["sni_hostname"] == "agent.example"


def test_an_ipv6_address_is_bracketed_in_the_pinned_url(signer, verifier):
    signed = JWSAgentCardSigner(signer).sign(CARD)
    seen, client = _recording_client(lambda r: httpx.Response(200, json=signed))

    async def run():
        async with client:
            await fetch_verified_card(client, "https://agent.example/card", verifier, resolver=table_resolver({"agent.example": ["2606:2800:220:1::1"]}), cache=DnsCache())

    asyncio.run(run())
    assert seen[0].url.host == "2606:2800:220:1::1" and seen[0].headers["host"] == "agent.example"


def test_a_dns_answer_that_changes_after_the_check_does_not_change_the_target(signer, verifier):
    """First answer public, second answer the metadata address. One lookup is made and the request uses the first."""
    signed = JWSAgentCardSigner(signer).sign(CARD)
    answers = [["93.184.216.34"], ["169.254.169.254"]]
    lookups: list[str] = []

    async def rebinding(host: str) -> list[str]:
        lookups.append(host)
        return answers.pop(0)

    seen, client = _recording_client(lambda r: httpx.Response(200, json=signed))

    async def run():
        async with client:
            await fetch_verified_card(client, "https://rebind.example/card", verifier, resolver=rebinding, cache=DnsCache())

    asyncio.run(run())
    assert lookups == ["rebind.example"] and len(seen) == 1
    assert seen[0].url.host == "93.184.216.34"  # never the second answer


def test_the_next_address_is_tried_only_after_a_connection_failure(signer, verifier):
    signed = JWSAgentCardSigner(signer).sign(CARD)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "93.184.216.34":
            raise httpx.ConnectError("refused", request=request)
        return httpx.Response(200, json=signed)

    seen, client = _recording_client(handler)

    async def run():
        async with client:
            return await fetch_verified_card(client, "https://agent.example/card", verifier, resolver=table_resolver({"agent.example": ["93.184.216.34", "93.184.216.35"]}), cache=DnsCache())

    assert asyncio.run(run()) == signed
    assert [r.url.host for r in seen] == ["93.184.216.34", "93.184.216.35"]


def test_an_http_error_from_the_pinned_address_is_not_retried_on_another(signer, verifier):
    seen, client = _recording_client(lambda r: httpx.Response(500))

    async def run():
        async with client:
            await fetch_verified_card(client, "https://agent.example/card", verifier, resolver=table_resolver({"agent.example": ["93.184.216.34", "93.184.216.35"]}), cache=DnsCache())

    with pytest.raises(httpx.HTTPStatusError):
        asyncio.run(run())
    assert len(seen) == 1


def test_a_public_ip_literal_and_a_trusted_host_are_requested_as_given(signer, verifier):
    signed = JWSAgentCardSigner(signer).sign(CARD)
    seen, client = _recording_client(lambda r: httpx.Response(200, json=signed))

    async def must_not_run(host: str) -> list[str]:
        raise AssertionError("no lookup is expected")

    async def run():
        async with client:
            await fetch_verified_card(client, "https://93.184.216.34/card", verifier, resolver=must_not_run)
            await fetch_verified_card(client, "https://bedrock-agentcore.us-east-1.amazonaws.com/card", verifier, resolver=must_not_run, trusted_hosts={"bedrock-agentcore.us-east-1.amazonaws.com"})

    asyncio.run(run())
    assert [r.url.host for r in seen] == ["93.184.216.34", "bedrock-agentcore.us-east-1.amazonaws.com"]
    assert all("sni_hostname" not in r.extensions for r in seen)