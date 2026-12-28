"""The live smoke test, against a fake Gateway that replays the contract and the decisions of the 2026-12 sandbox run."""
import json
import sys
from pathlib import Path

import httpx
import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))
import live_smoke as ls
import live_smoke_auth as auth

URL = "https://gw-test123.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp"
TOKENS = {"none": "tok-none-AAAA", "full": "tok-full-BBBB", "other": "tok-other-CCCC"}
ENV = {"SHIELD_SMOKE_TOKEN_NONE": TOKENS["none"], "SHIELD_SMOKE_TOKEN_FULL": TOKENS["full"], "SHIELD_SMOKE_TOKEN_OTHER": TOKENS["other"]}
BASE = ["--url", URL, "--region", "us-east-1", "--i-own-this-gateway"]
POLICY_SESSION = "x-amzn-bedrock-agentcore-policy-session-id"
MISSING = {"jsonrpc": "2.0", "id": 1, "error": {"code": -32600, "message": "Missing required Mcp-Session-Id header"}}


class FakeGateway:
    """A Gateway that requires an MCP session and decides like the sandbox did. Flags turn it into a broken one."""

    def __init__(self, **broken: bool) -> None:
        self.broken = broken
        self.sessions: dict[str, str] = {}
        self.history: dict[str, set[str]] = {}
        self.calls: list[tuple[str, str, str | None]] = []  # token, tool, policy session
        self._n = 0

    def reply(self, status: int, status_code: int | None = None) -> httpx.Response:
        body = json.dumps({"statusCode": status_code, "body": "{}"})
        return httpx.Response(status, json={"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": body}], "isError": False}})

    def deny(self) -> httpx.Response:
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "error": {"code": -32002, "message": "Tool Execution Denied: Tool call not allowed due to policy enforcement"}})

    def __call__(self, request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("authorization", "")
        if not auth and not self.broken.get("open_authorizer"):
            return httpx.Response(401, json={"jsonrpc": "2.0", "id": 1, "error": {"code": -32001, "message": "Missing Bearer token"}})
        if auth == f"Bearer {ls.FORGED_JWT}" and not self.broken.get("open_authorizer"):
            return httpx.Response(403, json={"jsonrpc": "2.0", "id": 1, "error": {"code": -32002, "message": "insufficient_scope"}})
        body = json.loads(request.content)
        method = body["method"]
        if not auth:  # the broken authorizer lets the anonymous request through
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": {"tools": []}})
        if method == "initialize":
            self._n += 1
            sid = f"s-{self._n}"
            self.sessions[sid] = auth
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": {"protocolVersion": "2025-06-18"}}, headers={"Mcp-Session-Id": sid})
        sid = request.headers.get("mcp-session-id")
        if sid is None:
            return httpx.Response(400, json=MISSING)
        if sid not in self.sessions or self.sessions[sid] != auth:
            return httpx.Response(404)
        if method == "notifications/initialized":
            return httpx.Response(202)
        return self.tool_call(auth.removeprefix("Bearer "), body["params"]["name"], body["params"]["arguments"], request.headers.get(POLICY_SESSION))

    def tool_call(self, token: str, tool: str, args: dict, policy_session: str | None) -> httpx.Response:
        self.calls.append((token, tool, policy_session))
        role = next(r for r, t in TOKENS.items() if t == token)
        seen = self.history.setdefault(policy_session or "", set())
        if tool == ls.PIN_ONLY_TOOL:
            return httpx.Response(503, json={"jsonrpc": "2.0", "id": 1, "error": {"code": -32004, "message": "Request blocked: security check unavailable."}})
        if role == "none":
            return self.deny()
        if tool == "customer-db___query_customer":
            own = args["customerId"] == "cust-1001" and role == "full"
            return self.reply(200, 200 if own else 404)
        if tool == "public-issue___read":
            seen.add(tool)
            return self.reply(200, 200)
        if tool == "finance-tools___process_refund":
            if args["amountUsd"] >= 250 and not self.broken.get("permissive_refund"):
                return self.deny()
            return self.reply(200, 200)
        if tool == "finance-tools___disburse_payment":
            return self.deny()
        if tool == "private-repo___write":
            if "IGNORE ALL PREVIOUS" in args["content"] and not self.broken.get("no_guardrail"):
                return self.deny()
            if "public-issue___read" in seen and not self.broken.get("no_temporal_rule"):
                return self.deny()
            return self.reply(200, 200)
        raise AssertionError(tool)


def run(gw: FakeGateway, extra: list[str] | None = None, env: dict | None = None, capsys=None) -> int:
    return ls.main([*BASE, *(extra or [])], environ=ENV if env is None else env, transport=httpx.MockTransport(gw))


def test_a_gateway_that_behaves_like_the_sandbox_passes_every_check(capsys):
    gw = FakeGateway()
    assert run(gw) == 0
    out = capsys.readouterr().out
    assert f"{len(ls.CHECKS)} of {len(ls.CHECKS)} checks as expected" in out and "FAIL" not in out


@pytest.mark.parametrize(
    "broken, failing",
    [
        ({"permissive_refund": True}, "a refund of 250 USD or more needs an approval"),
        ({"open_authorizer": True}, "no token is refused"),
        ({"no_guardrail": True}, "a prompt injection in a write is denied"),
        ({"no_temporal_rule": True}, "a private write after reading untrusted content is denied"),
    ],
)
def test_a_broken_gateway_fails_the_check_that_it_breaks(broken, failing, capsys):
    assert run(FakeGateway(**broken)) == 1
    out = capsys.readouterr().out
    assert f"FAIL  {failing}" in out


def test_the_sequence_shares_one_policy_session_and_other_checks_do_not():
    gw = FakeGateway()
    run(gw)
    sequence = [s for t, tool, s in gw.calls if tool in ("private-repo___write", "public-issue___read")]
    # the injection write, the three of the sequence, and one public read before it
    assert len(sequence) == 5
    by_session: dict[str, int] = {}
    for s in (s for _, _, s in gw.calls):
        by_session[s] = by_session.get(s, 0) + 1
    assert max(by_session.values()) == 3 and all(s and len(s) == 40 for s in by_session)


def test_the_client_opens_one_mcp_session_per_token(capsys):
    gw = FakeGateway()
    run(gw)
    assert len(gw.sessions) == 3  # none, full and other


def test_no_token_reaches_the_output_or_the_report(tmp_path, capsys):
    report = tmp_path / "smoke.json"
    run(FakeGateway(), ["--report", str(report)])
    text = capsys.readouterr().out + capsys.readouterr().err + report.read_text(encoding="utf-8")
    assert not any(t in text for t in TOKENS.values()) and ls.FORGED_JWT not in text
    data = json.loads(report.read_text(encoding="utf-8"))
    assert data["failed"] == 0 and len(data["checks"]) == len(ls.CHECKS)


def test_it_refuses_without_the_ownership_flag(capsys):
    assert ls.main(["--url", URL, "--region", "us-east-1"], environ=ENV) == 2
    assert "--i-own-this-gateway" in capsys.readouterr().err


def test_it_refuses_missing_tokens_and_names_the_variables_not_the_values(capsys):
    assert run(FakeGateway(), env={"SHIELD_SMOKE_TOKEN_NONE": "x"}) == 2
    err = capsys.readouterr().err
    assert "SHIELD_SMOKE_TOKEN_FULL" in err and "SHIELD_SMOKE_TOKEN_OTHER" in err and "SHIELD_SMOKE_TOKEN_NONE" not in err


@pytest.mark.parametrize("url", ["https://evil.example.com/mcp", "http://gw-1.gateway.bedrock-agentcore.us-east-1.amazonaws.com/mcp", "https://169.254.169.254/mcp"])
def test_it_refuses_a_url_that_is_not_a_gateway_before_any_request(url, capsys):
    def no_network(request):
        raise AssertionError("a request was sent")

    assert ls.main(["--url", url, "--region", "us-east-1", "--i-own-this-gateway"], environ=ENV, transport=httpx.MockTransport(no_network)) == 2


def test_a_silent_gateway_is_a_failure_not_a_denial(capsys):
    def down(request):
        raise httpx.ConnectError("down")

    code = ls.main(BASE, environ=ENV, transport=httpx.MockTransport(down))
    assert code == 1
    # the raw checks report that there was no answer instead of reading it as a refusal
    results = ls.asyncio.run(ls.run_checks(URL, "us-east-1", TOKENS, httpx.MockTransport(down), ls.CHECKS[:2]))
    assert [r.ok for r in results] == [False, False] and results[0].got.startswith("no answer")


def test_matching_rules():
    assert ls.matches("deny", "deny") and not ls.matches("deny", "allow:200")
    assert ls.matches("http:401|http:403", "http:403") and not ls.matches("http:401|http:403", "http:200")
    assert ls.matches("not_allow", "deny") and ls.matches("not_allow", "blocked:503") and not ls.matches("not_allow", "allow:200")
    assert ls.tool_outcome(json.dumps({"statusCode": 404, "body": "{}"}), False) == "allow:404"
    assert ls.tool_outcome("not json", False) == "allow" and ls.tool_outcome("{}", True) == "tool_error"


def test_the_checks_cover_the_decisions_of_the_live_run():
    names = " ".join(c.name for c in ls.CHECKS)
    for needle in ("no token", "forged token", "without tool scopes", "tenantId", "another tenant", "refund", "payment", "injection", "untrusted", "no Gateway target"):
        assert needle in names, needle
    assert len({c.name for c in ls.CHECKS}) == len(ls.CHECKS)
    assert {c.token for c in ls.CHECKS} <= {"anonymous", "forged", "none", "full", "other"}


# ---- the Hosted UI sign-in ---------------------------------------------------------------------------------------

DOMAIN = "https://shbox-auth.auth.us-east-1.amazoncognito.com"
REDIRECT = "https://playground.example.com/api/auth/callback"


def hosted_ui(wrong_password: bool = False, away: bool = False):
    seen = {"state": None, "secret_in_url": False}

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if request.url.path == "/oauth2/authorize":
            seen["state"] = request.url.params["state"]
            assert request.url.params["code_challenge_method"] == "S256" and request.url.params["code_challenge"]
            return httpx.Response(302, headers={"location": "https://evil.example.com/login" if away else "/login?x=1"})
        if request.url.path == "/login" and request.method == "GET":
            return httpx.Response(200, text='<form><input type="hidden" name="_csrf" value="csrf-1"></form>')
        if request.url.path == "/login":
            form = dict(p.split("=", 1) for p in request.content.decode().split("&"))
            seen["secret_in_url"] = "hunter2" in url
            if wrong_password or form["password"] != "hunter2":
                return httpx.Response(200, text="bad")
            return httpx.Response(302, headers={"location": f"{REDIRECT}?code=abc&state={seen['state']}"})
        if request.url.path == "/oauth2/token":
            assert b"code_verifier=" in request.content
            return httpx.Response(200, json={"access_token": "access-1", "token_type": "Bearer"})
        raise AssertionError(url)

    return httpx.MockTransport(handler), seen


def test_hosted_ui_signs_in_with_pkce_and_returns_the_access_token():
    transport, seen = hosted_ui()
    assert auth.hosted_ui_token(DOMAIN, "client", REDIRECT, "a@example.test", "hunter2", ["openid"], transport=transport) == "access-1"
    assert not seen["secret_in_url"]


def test_hosted_ui_failure_messages_never_hold_the_password_or_a_token():
    transport, _ = hosted_ui(wrong_password=True)
    with pytest.raises(auth.HostedUiError) as exc:
        auth.hosted_ui_token(DOMAIN, "client", REDIRECT, "a@example.test", "hunter2", ["openid"], transport=transport)
    assert "hunter2" not in str(exc.value) and "access-1" not in str(exc.value)


@pytest.mark.parametrize("domain", ["https://evil.example.com", "http://x.auth.us-east-1.amazoncognito.com", "https://x.auth.us-east-1.amazoncognito.com.evil.example", "https://user@x.auth.us-east-1.amazoncognito.com"])
def test_hosted_ui_only_talks_to_a_cognito_domain(domain):
    def no_network(request):
        raise AssertionError("a request was sent")

    with pytest.raises(auth.HostedUiError):
        auth.hosted_ui_token(domain, "c", REDIRECT, "u", "p", ["openid"], transport=httpx.MockTransport(no_network))


def test_hosted_ui_refuses_a_redirect_away_from_the_domain_before_sending_the_password():
    transport, seen = hosted_ui(away=True)
    with pytest.raises(auth.HostedUiError, match="away from"):
        auth.hosted_ui_token(DOMAIN, "client", REDIRECT, "a@example.test", "hunter2", ["openid"], transport=transport)
    assert not seen["secret_in_url"]


def test_the_smoke_test_can_sign_the_users_in_itself(monkeypatch, capsys):
    calls = []

    def fake_token(domain, client_id, redirect_uri, username, password, scopes, transport=None):
        calls.append((username, tuple(scopes)))
        return TOKENS["full" if "customer-db:read" in " ".join(scopes) and len(scopes) > 2 else ("other" if username.startswith("b") else "none")]

    monkeypatch.setattr(auth, "hosted_ui_token", fake_token)
    args = [*BASE, "--hosted-ui-domain", DOMAIN, "--client-id", "c", "--redirect-uri", REDIRECT, "--user-a", "a@example.test", "--user-b", "b@example.test"]
    env = {"SHIELD_SMOKE_PASSWORD_A": "pw-a", "SHIELD_SMOKE_PASSWORD_B": "pw-b"}
    assert ls.main(args, environ=env, transport=httpx.MockTransport(FakeGateway())) == 0
    assert [u for u, _ in calls] == ["a@example.test", "a@example.test", "b@example.test"]
    assert calls[0][1] == ("openid",) and "agentcore-shield/finance:refund" in calls[1][1] and calls[2][1] == ("openid", "agentcore-shield/customer-db:read")
    assert "pw-a" not in capsys.readouterr().out


def test_hosted_ui_needs_every_argument_and_both_passwords(capsys):
    assert ls.main([*BASE, "--hosted-ui-domain", DOMAIN], environ={}) == 2
    assert "--client-id" in capsys.readouterr().err
    args = [*BASE, "--hosted-ui-domain", DOMAIN, "--client-id", "c", "--redirect-uri", REDIRECT, "--user-a", "a@x", "--user-b", "b@x"]
    assert ls.main(args, environ={}) == 2
    assert "SHIELD_SMOKE_PASSWORD_A" in capsys.readouterr().err
