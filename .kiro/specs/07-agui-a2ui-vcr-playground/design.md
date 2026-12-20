# Design: AG-UI, A2UI, and VCR Red/Blue Playground

## 1. Checked facts
Versions were read from the npm registry and the installed packages, not assumed.

| Topic | Finding | Effect on the design |
|---|---|---|
| Framework | next 16.4.6, react 19.3.1, Turbopack build | App Router, `src/app/` |
| CopilotKit | `@copilotkit/react-core` and `@copilotkit/runtime` 1.91.0. The v2 API is the `/v2` subpath: `<CopilotKit runtimeUrl useSingleEndpoint>`, `useAgent({agentId})`, `CopilotRuntime({agents})`, `createCopilotRuntimeHandler({mode: "single-route"})` | v2 API through the subpath. `@copilotkitnext/*` rejected: it peer-pins `@ag-ui/*` 0.0.48 |
| CopilotKit single route | One POST with the envelope `{method, params, body}`. The agents factory gets only `{request}`, and the body is already consumed by then | The session is derived per run from `RunAgentInput.threadId` in `requestInit`, not in the factory |
| CopilotKit errors | Errors thrown in the agents factory become HTTP 500 with the message | `POST` authenticates before the handler and answers 401 itself |
| CopilotKit threads | Without `identifyUser`, a thread id works as a capability; listing is refused with 403 | `identifyUser` returns the Cognito `sub`; the name is a fixed label (no PII) |
| AG-UI | `@ag-ui/client` and `@ag-ui/core` 1.0.5. Event zod schemas are exported from `@ag-ui/core/schemas` (`EventSchemas`), not the package root. `SUBAGENT_STARTED` requires `subagentRunId` and `name` | Cassettes are validated with `EventSchemas` |
| AG-UI `HttpAgent` | `requestInit(input)` is the documented override point; `fetch` is configurable | Headers are added in `requestInit`; fetch refuses redirects |
| rxjs | `@ag-ui/client` 1.0.5 depends on exactly `rxjs@7.8.1`; a second copy breaks `Observable` types | The frontend pins `rxjs` 7.8.1 |
| A2UI | CopilotKit's A2UI 1.0 renderer cannot call renderer functions back to the app | Buttons start a new run with `forwardedProps.hitlDecision` |
| Vitest | 5.1.2 removed `environmentMatchGlobs` | DOM tests use `// @vitest-environment jsdom` |
| Static export | `output: "export"` cannot contain route handlers | The static build sets `pageExtensions: ["tsx"]`, so every `route.ts` is dropped |
| PKCE | RFC 7636 Appendix B vector checked in tests | |

## 2. Architecture
```
Browser (Playground, client components)
  ├─ VCR mode: fetch manifest + cassette (same origin) → verify SHA-256 → validate → VcrPlayer → reducePane → panes
  └─ Live mode (server build only): CopilotKit v2 provider → POST /api/copilotkit (cookie, same origin)
BFF (Next.js route handlers, server only)
  ├─ /api/auth/login, /callback, /session  Cognito Hosted UI, Authorization Code + PKCE S256
  └─ /api/copilotkit  authenticate → CopilotRuntime(agents: blue, red; identifyUser: sub)
        └─ BedrockAgentCoreRuntimeHttpAgent (per pane)
              ├─ HITL decision? → POST {HITL_API_URL}/approvals/{id}/decision (bearer) → hitlResult
              └─ POST bedrock-agentcore.<region>.amazonaws.com/runtimes/<ARN>/invocations/
                    headers: Authorization: Bearer <token>, X-Amzn-Bedrock-AgentCore-Runtime-Session-Id
```
Both modes feed the same `reducePane`, so the Red and Blue panes, the telemetry cards, and the Event Inspector behave the same with recorded and live events.

## 3. Two builds from one tree
| | Server build (`next build`) | Static export (`build:static`) |
|---|---|---|
| Trigger | default | `SHIELD_STATIC_EXPORT=1` (set by `scripts/build-static.mjs`) |
| Routes | pages plus `route.ts` handlers | pages only (`pageExtensions: ["tsx"]`) |
| `NEXT_PUBLIC_SHIELD_LIVE` | `1` unless set | forced `0` |
| Live client code | lazily loaded chunk | removed: `LiveSession` is `() => null` when the inlined flag is off (JS drops from about 18.6 MB to about 0.7 MB) |
| Other | security headers (CSP `frame-ancestors 'none'`, `nosniff`, `X-Frame-Options: DENY`) | `trailingSlash`, unoptimized images, `basePath` from `NEXT_PUBLIC_BASE_PATH`, `out/.nojekyll` |

`scripts/verify-static-export.mjs` fails the static build on an `out/api` folder, a cassette hash mismatch, or any of these strings in the output: the session header name, `shield_tokens`, `COGNITO_CLIENT_ID`, `SHIELD_BLUE_RUNTIME_ARN`, `HITL_API_URL`, `/api/copilotkit`, `/api/auth/`, an `AKIA` key shape, `aws_secret_access_key`.

## 4. Cassette format (schemaVersion 1)
```json
{
  "schemaVersion": 1, "id": "ASI01-goal-hijack", "owaspId": "ASI01", "title": "...", "prompt": "...", "recordedWith": "...",
  "tracks": {
    "red":  { "frames": [ { "at": 0, "event": { "type": "RUN_STARTED", ... } } ], "spans": [ ... ] },
    "blue": { "frames": [ { "at": 2800, "await": { "actions": ["hitl.approve", "hitl.reject"], "prompt": "..." } },
                          { "at": 3300, "branch": "hitl.reject", "event": { ... } } ], "spans": [ ... ] }
  }
}
```
- `at` is milliseconds from the start of the run. A frame is an AG-UI event or an `await` marker.
- Frames after an `await` may carry a `branch`; only the chosen branch plays. Branches may overlap in time, so order and lifecycle are checked per playback path (unbranched frames plus one branch).
- `spans` are OpenTelemetry spans (`traceId`, `spanId`, `parentSpanId`, `service`, `durationMs`, `status`, attributes), revealed when playback reaches `at`.
- `manifest.json`: `{version: 1, algorithm: "SHA-256", cassettes: [{id, file, sha256, owaspId}]}`, built by `scripts/build-cassette-manifest.mjs`. `.gitattributes` marks the cassettes `-text`.
- Load order: manifest → entry by id → fetch bytes → SHA-256 compare (constant time) → strict UTF-8 decode → JSON → zod schema → `EventSchemas` per event → path checks → id equals manifest id.

The manifest is not signed. It catches corrupted, truncated, or swapped files. It does not stop someone who can rewrite the whole site, who could also rewrite the manifest. Signing (for example with a key pinned in the bundle) is possible later but would protect only against a CDN or mirror that alters JSON and leaves JS alone.

## 5. Player
`VcrPlayer(cassette, listener, scheduler)`. The scheduler is injected (`realScheduler` in the app, a fake clock in tests), so playback never reads the wall clock.
- Timeline: both tracks merged, sorted by `at`, red before blue at equal times, then file order.
- States: `idle`, `playing`, `paused`, `awaiting`, `finished`.
- Delay to the next frame: `(next.at - current.at) / speed`, speeds 0.5, 1, 2. Changing speed while playing reschedules.
- `step()` emits one frame and pauses. `dispatch(action)` resolves an `await`; it resumes playing if the marker was reached by playing and stays paused if it was reached by stepping.

## 6. A2UI catalog and parser
Catalog id `agentcore-shield/playground-catalog/1.0`.

| Component | Literal props | Bindable | Children |
|---|---|---|---|
| Card | title | title | Text, DiffTable, Badge, Button, Row |
| Row | | | Text, DiffTable, Badge, Button |
| Text | text, variant (body, caption, heading, mono) | text | |
| Badge | label, tone (neutral, info, success, warning, danger) | label | |
| DiffTable | rows | rows (must be bound) | |
| Button | label, action (hitl.approve, hitl.reject), style (primary, danger, neutral) | | |

`parseSurfaceContent(content)`:
1. `scan` walks the whole value first. It refuses forbidden keys, `on[A-Z]` keys, non-plain objects, non-finite numbers, strings over 2000 characters, depth over 12, and strings matching the markup rule (`<` plus a letter, `!`, `/` or `?`; `&#`; named entities; `javascript:`, `vbscript:`, `data:text/html`; `on<name>=` after a word boundary). The word boundary keeps ordinary text such as `conditions=ok` usable; a handler only works as an attribute, and attributes need markup, which is refused separately.
2. Envelope rules: `version: "1.0"`, 1 to 64 messages, one surface id, `createSurface` first with this catalog id, at most one `updateComponents`, `deleteSurface` alone.
3. Components: id pattern, catalog type (own property only, so `toString` is refused), catalog props, enums, binding rules, allowed actions, Buttons need an action. The tree from `root` must be acyclic, use allowed child types, have no orphans, depth up to 8, and up to 64 components.
4. Data model: `updateDataModel {surfaceId, path, value}` with a JSON pointer; a value is a string or a list of up to 50 `{field, before, after}` rows. Every bound path must exist, and only `rows` may bind to a list.

Errors are `A2UIError(code)` with stable codes (`a2ui.markup_rejected`, `a2ui.forbidden_key`, `a2ui.component_not_in_catalog`, ...). `reducePane` records a rejected surface's code, and the pane shows "UI surface rejected by the A2UI catalog: <code>". The renderer maps components to fixed React elements with fixed class names and renders every value as text.

## 7. HITL approval (ASI09)
1. The Supervisor emits a surface `approval-<uuid>` whose DiffTable is bound to `/serverVerifiedDiff`, a value the server writes from the Step Functions input. The model does not write it.
2. Approve or Reject calls `live.decide(action, uuid)`, which starts a new run on the Blue agent with `forwardedProps.hitlDecision {action, approvalRequestId}`.
3. `BedrockAgentCoreRuntimeHttpAgent.run` validates the decision (allowed action, UUID), POSTs `{decision: "APPROVE" | "REJECT"}` to `{HITL_API_URL}/approvals/{uuid}/decision` with the user's bearer token, and only then runs the Supervisor with `forwardedProps.hitlResult {approvalRequestId, status}`.
4. The HITL callback API (spec 04) holds the task token and calls `SendTaskSuccess` or `SendTaskFailure`. The token never leaves AWS.
5. Any failure (bad decision, no HITL API, non-2xx) errors the run before the Runtime is called.

In VCR mode the same card drives `VcrPlayer.dispatch`, which picks the recorded branch.

## 8. Identity and sessions
- Login: `randomToken()` verifier, state, and nonce in a short-lived httpOnly `shield_pkce` cookie; redirect to `/oauth2/authorize` with `code_challenge_method=S256`.
- Callback: compare state, exchange the code at `/oauth2/token` with the verifier (public client, no secret, `redirect: "error"`), store `{access_token, id_token, expires_at}` in the httpOnly, Secure, SameSite=Lax `shield_tokens` cookie.
- BFF check (`usableToken`): parse the forwarded token (access by default, id with `SHIELD_FORWARD_TOKEN=id`), require `sub`, `exp` more than 30 s ahead, `iss` equal to the pool issuer, and `client_id` (access token) or `aud` (id token) equal to the app client. The signature is verified by the AgentCore JWT authorizer; the BFF check only prevents forwarding a token that is obviously wrong.
- Session id: `shield-sess-` + UUIDv8 of `SHA-256("agentcore-shield|<mode>|<len>:<sub>|<len>:<threadId>")`, 48 characters. Length prefixes stop `("ab","c")` and `("a","bc")` from colliding. It is computed in `requestInit` for each run, so concurrent threads of one user get separate sessions and a retry of a thread reuses its session (no 409 from a shared session).

## 9. Telemetry
The Supervisor publishes Shield telemetry in agent state under `/shield`:
`verdict {engine, decision, policyId, reason}`, `drift {score, decision, signals {semantic, hiddenInstruction, namespace, writeRate}}`, `automatedReasoning {status, rule}`, `traceId`, `outcome {compromised, summary}`. `applyPatch` supports add, replace, and remove, ignores other ops, and skips paths with `__proto__`, `prototype`, or `constructor`. The drift gauge marks 35 (QUARANTINE) and 60 (DENY), the thresholds of `titan_drift.py` (spec 01).

## 10. Decisions and alternatives
| Decision | Alternatives | Why |
|---|---|---|
| Server-side PKCE with httpOnly cookies | Amplify or `oidc-client` in the browser | Tokens never reach JS; the BFF is the only token holder |
| Red and Blue as separate Runtime deployments | One Runtime with a `mode` flag from the browser | The browser must never be able to switch enforcement off |
| Session derived per run in `requestInit` | Read the thread in the factory | The factory cannot read the consumed body (found in tests); a fixed fallback would make every thread share a session |
| HITL as a new run | CopilotKit renderer callbacks | Not supported by CopilotKit A2UI 1.0 |
| Own strict parser plus own renderer | CopilotKit's built-in A2UI renderer | The prompt requires an allowlist and rejection of HTML and theme keys; the built-in renderer's basic catalog is broader |
| Synthetic, scripted cassettes | Recording from AWS now | No deployed stack yet; the script makes them reproducible and reviewable |
| One cassette generator for the starters | Hand-written JSON | Byte-stable output and a single manifest step |

## 11. Defects found while testing
- The first ASI01 cassette failed validation because its two branches overlapped in time. The validator now checks each playback path.
- The first MCP03 cassette emitted `STATE_DELTA` after `RUN_ERROR`, which AG-UI 1.0 forbids. The generator now sets the outcome before the error, and the validator refuses events after a terminal event.
- `BedrockAgentCoreRuntimeHttpAgent` did not typecheck with two rxjs copies; rxjs is pinned to 7.8.1.
- The BFF derived every session from thread `default`; fixed as described in section 8.
- Unauthenticated BFF calls returned 500; they now return 401.
- The static export shipped the CopilotKit Live bundle and a `/api/auth/login` redirect that would 404 on GitHub Pages; both are removed from the export, and the verify script checks for them.

## 12. Limits and unverified points
- Cassettes are synthetic. Event shapes match `@ag-ui/core` 1.0.5, but they are not recordings of the deployed Supervisor.
- Severity values are assigned by this project. All five CVE references are published records in other products: CVE-2026-103956/7/8 in Loom for AWS (AWS Security Bulletin 2026-124-AWS), CVE-2025-54136 in Cursor, CVE-2025-6514 in `mcp-remote`. The scenarios are labeled "inspired by". Only 5 of the 20 scenarios have a CVE reference.
- Live mode was not run against AWS: it needs the two Supervisor Runtime ARNs, a Cognito user pool and app client with the callback URL, and the HITL callback API from spec 04.
- The static export was checked by build and by the verify script, not in a browser.
- The Supervisor (spec 02) must emit the `/shield` state keys and the `approval-<uuid>` surface described here; that contract is not yet tested end to end.
