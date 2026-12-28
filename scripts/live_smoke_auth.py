"""Get an access token from the Cognito Hosted UI the way the Playground does (authorization code with PKCE).

For the test users of a sandbox only. The password comes from the caller (an environment variable, never an argument), and
neither it nor a token is printed, logged or put in an error message. Only a Cognito Hosted UI domain is accepted, so the
password goes nowhere else.

It signs in through the classic Hosted UI login form, which is how the sandbox pool of docs/LIVE_RUN_2026-12.md works. A
pool that uses the newer managed login pages, or that requires MFA, needs a different flow, and this fails with a short message.
"""
from __future__ import annotations

import base64
import hashlib
import re
import secrets
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx

HOSTED_UI_DOMAIN = re.compile(r"https://[a-z0-9][a-z0-9-]{0,62}\.auth\.[a-z0-9-]{1,32}\.amazoncognito\.com")


class HostedUiError(RuntimeError):
    """The sign-in did not complete. The message names the step, never a value."""


def hosted_ui_token(
    domain: str,
    client_id: str,
    redirect_uri: str,
    username: str,
    password: str,
    scopes: list[str],
    transport: httpx.BaseTransport | None = None,
) -> str:
    """Sign in and return an access token with ``scopes``."""
    domain = domain.rstrip("/")
    if not HOSTED_UI_DOMAIN.fullmatch(domain):
        raise HostedUiError("the domain must be a Cognito Hosted UI domain (https://<prefix>.auth.<region>.amazoncognito.com)")
    if not redirect_uri.startswith("https://"):
        raise HostedUiError("the redirect URI must be https")
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    state = secrets.token_urlsafe(16)
    params = {
        "response_type": "code", "client_id": client_id, "redirect_uri": redirect_uri, "scope": " ".join(scopes),
        "state": state, "code_challenge": challenge, "code_challenge_method": "S256",
    }
    with httpx.Client(follow_redirects=False, timeout=30, transport=transport) as http:
        start = http.get(f"{domain}/oauth2/authorize?{urlencode(params)}")
        login = start.headers.get("location")
        if start.status_code not in (301, 302, 303) or not login:
            raise HostedUiError(f"authorize answered {start.status_code}")
        login = login if login.startswith("https://") else domain + login
        if not login.startswith(domain + "/"):
            raise HostedUiError("authorize redirected away from the Hosted UI domain")
        page = http.get(login)
        csrf = re.search(r'name="_csrf"\s+value="([^"]+)"', page.text)
        if page.status_code != 200 or not csrf:
            raise HostedUiError("the login page has no classic form (managed login or an unexpected page)")
        done = http.post(
            login,
            data={"_csrf": csrf.group(1), "username": username, "password": password, "cognitoAsfData": "", "signInSubmitButton": "Sign in"},
            headers={"Origin": domain, "Referer": login},
        )
        location = done.headers.get("location", "")
        query = parse_qs(urlsplit(location).query)
        if "code" not in query:
            raise HostedUiError("sign-in did not return a code (wrong password, MFA required, or the user cannot sign in)")
        if query.get("state") != [state]:
            raise HostedUiError("the state does not match")
        token = http.post(
            f"{domain}/oauth2/token",
            data={"grant_type": "authorization_code", "client_id": client_id, "code": query["code"][0], "redirect_uri": redirect_uri, "code_verifier": verifier},
        )
        if token.status_code != 200 or "access_token" not in token.json():
            raise HostedUiError(f"the token endpoint answered {token.status_code}")
        return str(token.json()["access_token"])
