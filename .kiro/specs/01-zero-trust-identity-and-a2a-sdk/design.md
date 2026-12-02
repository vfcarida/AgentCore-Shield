# Design: Zero-Trust Identity and A2A SDK

## Layout

```
packages/strands-agentcore-shield/
  pyproject.toml
  src/strands_agentcore_shield/
    __init__.py            public exports, version
    errors.py              exception hierarchy
    a2a_sigv4.py           SigV4A2AAuth, build_runtime_url
    jcs.py                 RFC 8785 canonicalization
    a2a_card_jws.py        JWSAgentCardSigner / Verifier, key backends
    session_lock.py        SessionConcurrencyManager
    memory_namespace.py    namespace template resolution
    obo_identity.py        AgentCoreOBOClient, narrow_scopes
    a2ui_strands_adapter.py  ShieldA2UIStrandsAgent, catalog, validator
    titan_drift.py         TitanV2DriftScorer
    py.typed
  tests/                   unit tests
red-team/pbt/              three Hypothesis invariants
```

Dependencies: `httpx`, `boto3` (brings `botocore`), `cryptography`. No dependency on `ag-ui-strands`: the adapter wraps any object with `async def run(input_data)` that yields AG-UI event dicts or objects with `model_dump`.

All errors derive from `ShieldError`. Every module fails closed by raising; none returns a permissive default.

## a2a_sigv4

- URL: `https://bedrock-agentcore.{region}.amazonaws.com/runtimes/{quote(arn, safe="")}/invocations/`. `build_runtime_url` is the only builder.
- `SigV4A2AAuth(region, allowed_hosts, credentials=None, service="bedrock-agentcore")`. `allowed_hosts` is an exact-match set. Wildcards are not supported.
- `auth_flow`: `check_url`, credentials, sign, `yield`, then raise if the response is a redirect (R1.9).
- Redirects: httpx calls `auth_flow` once per request and handles redirects inside, so a redirect target never reaches `auth_flow`. A test showed this. Request event hooks do run for each hop. `create_async_client` disables redirects and installs the hook; `request_hook` is available for callers who enable redirects (R1.10).
- Signing: build a `botocore.awsrequest.AWSRequest` holding only `host`, `content-type`, and the session header, then `SigV4Auth.add_auth`. botocore adds `x-amz-date` and `x-amz-security-token`. Copy `Authorization`, `X-Amz-Date`, and `X-Amz-Security-Token` onto the httpx request. Other headers (user-agent, accept, content-length, tracing) are not signed, so proxies that rewrite them don't break the signature.
- `_check_url`: scheme, userinfo, host in allowlist, and host not an IP literal in a blocked range. The allowlist constructor refuses IP literals and empty sets.
- Limit: the allowlist is by name. It does not resolve DNS, so it does not defend against a hostile resolver for an allowed name. The allowed names are `*.amazonaws.com` endpoints and TLS validation covers them.

## a2a_card_jws

- `jcs.canonicalize(obj) -> bytes`: sorted keys by UTF-16 code units, minimal string escapes, ES6 number formatting for floats, integers limited to ±(2^53-1), `NaN` and infinities rejected, non-string keys rejected.
- Signing input: `b64url(protected) + "." + b64url(JCS(card without "signatures"))`. The payload is detached; it is recomputed from the card on verify.
- The card gains `signatures: [{"protected": ..., "signature": ...}]`. `protected` is `{"alg":"ES256","kid":...,"typ":"JOSE"}`.
- Signature encoding is raw `R || S` (64 bytes), as JWS requires. KMS returns DER, so the KMS backend converts.
- Backends: `LocalES256Signer(private_key, kid)` and `KmsES256Signer(client, key_id, kid)`. Verifier takes `trusted_keys: Mapping[kid, EllipticCurvePublicKey]`. `public_key_from_kms` loads a KMS public key once, so verification is local.
- `verify(card: Mapping)` and `verify_bytes(raw: bytes)`. `verify_bytes` parses strictly (duplicate keys, NaN, invalid UTF-8 rejected), then verifies. Any exception becomes `AgentCardVerificationError`.
- `fetch_verified_card(client, url, verifier)` is the only supported way to get a card for dispatch.
- A card that has two signatures: verifier needs at least one valid signature from a trusted `kid`.

## session_lock

- `derive_session_id(parent, branch, namespace="")` gives `"shield-sess-" + sha256(len-prefixed parts).hexdigest()` (76 characters). Length prefixes make `("a","bc")` and `("ab","c")` distinct.
- `normalize_session_id(raw)`: returns `raw` if it is at least 33 characters and matches `[A-Za-z0-9][A-Za-z0-9_-]{32,255}`, else derives from it.
- `serialized(session_id)` is an async context manager over a per-session `asyncio.Lock` held in a refcounted table, removed when the last waiter leaves.
- Limit: locks serialize inside one process. Multiple replicas need derived IDs per branch or an external lock.

## memory_namespace

`resolve_namespace(template, values)`: the template must start and end with `/`; each `{name}` placeholder must be a whole path segment; values must match `[A-Za-z0-9_.-]+`, not be `.` or `..`. The trailing slash makes `/t/tenant1/` not a prefix of `/t/tenant10/`. `is_within(namespace, candidate)` normalizes and rejects traversal before the prefix test.

## obo_identity

- `OBOConfig` is a frozen dataclass: `issuer`, `audience`, `workload_name`, `credential_provider_name`, `allowed_scopes`, `grant_type`, `resource_audiences`, `region`. `__post_init__` validates, so a bad config cannot construct a client.
- `grant_type` is `TOKEN_EXCHANGE` (RFC 8693) or `JWT_AUTHORIZATION_GRANT` (RFC 7523). It mirrors the credential provider's `OnBehalfOfTokenExchangeGrantType` setting. The data-plane call always uses `oauth2Flow="ON_BEHALF_OF_TOKEN_EXCHANGE"`. The SDK checks the configured value is one of the two, and the provider is configured in IaC.
- `narrow_scopes(requested, ceiling)` is a pure function: reject empty, reject anything not in the ceiling, return a sorted tuple. The request is denied rather than silently trimmed, so a caller never gets less than it asked for without knowing.
- `exchange(user_jwt, scopes)`: claim precheck (`iss`, `aud`, `exp`; signature is validated by AgentCore in `GetWorkloadAccessTokenForJWT`), narrow, step 1 call, step 2 call, check `accessToken`. `aexchange` runs it in a thread.
- `OBOToken.access_token` is excluded from `repr`.

## a2ui_strands_adapter

- Envelope keys: `createSurface {surfaceId, catalogId}`, `updateComponents {surfaceId, components}`, `updateDataModel {surfaceId, path, value}`, `deleteSurface {surfaceId}`. Component format is a flat list: `{"id", "component", ...props, "children": [ids]}`. An optional `version` must equal `"1.0"`.
- `SecurityCatalog` maps component type to allowed props, whether it takes children, and allowed child types. Defaults: `Column`, `Row`, `Card` (containers); `Text`, `Badge`, `DiffView`, `Button` (leaves). Validation: unique ids, a `root` id, child ids exist, no cycles, depth at most 8, at most 64 components, string length at most 2000, forbidden keys rejected at any depth.
- Bindings: a prop value that is a dict must be exactly `{"@path": "/..."}` with a JSON pointer without `..`. Any other dict is rejected.
- Server-bound paths are all `@path` values in the surface. LLM `updateDataModel` for those paths is rejected. Values come from `server_data(surface_id) -> Mapping[path, value]`; a missing path rejects the surface. The adapter then emits its own `updateDataModel` envelope, so the value goes from the server to the client and never through the LLM context.
- State: per-surface stored envelopes. Each change emits one `ACTIVITY_SNAPSHOT` with `messageId = "a2ui-" + surfaceId`, `content = {"version": "1.0", "messages": [...]}`, `replace: true`. `deleteSurface` emits a snapshot with the delete message and drops the state.
- The `CUSTOM` event named `shield.a2ui` with a list of envelopes is the hook for a Strands tool to request a surface.

## titan_drift

- `embed(text)`: `invoke_model(modelId="amazon.titan-embed-text-v2:0", body={"inputText", "dimensions": 1024, "normalize": true, "embeddingTypes": ["float"]})`. The result must be 1024 finite floats.
- Cosine distance is `1 - cos`, clamped to [0, 2]. Semantic signal is `min(1, distance / saturation_distance)`, default 0.8. This default is uncalibrated and must be tuned on real memory data.
- Hidden instruction signal: zero-width, bidi-control, and Unicode tag characters, and a list of instruction-override phrases. Signal is the maximum of the two sub-scores.
- Namespace signal: 1.0 when the candidate is outside the expected namespace.
- Write-rate signal: `WriteRateTracker` counts writes in a sliding window. Signal is 0 up to the expected rate and reaches 1 at 4 times that rate.
- Composite is `100 * (0.40 s + 0.25 h + 0.25 n + 0.10 w)`. A namespace violation alone scores 25 and is `ALLOW`. This follows the specified weights. A caller that treats cross-namespace writes as always unacceptable should also deny on `signals.namespace == 1.0`.

## Tests

Unit tests in `packages/strands-agentcore-shield/tests/` use no network: botocore clients are replaced by stubs. The three Hypothesis tests in `red-team/pbt/` run 1,000 examples each with `deadline=None`.
