"""Tests for the Poetic sign-in wrapper.

Run from the repo root:
    pip install -r poetic/requirements.txt fakeredis pytest
    python -m pytest poetic/tests -v

Google is mocked with httpx.MockTransport and Key Value with fakeredis, so no
credentials or network access are needed.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import json
import logging
import os
import secrets
import time
from urllib.parse import parse_qs, urlparse

import fakeredis
import httpx
import pytest
from mcp.server.fastmcp import FastMCP
from starlette.responses import JSONResponse

from poetic import oauth_provider
from poetic.app import RateLimitMiddleware, RedactCallbackQueryFilter, build_app
from poetic.config import ConfigError, Settings
from poetic.store import SessionStore

ISSUER = "http://localhost:8000"
RESOURCE = f"{ISSUER}/mcp"
CLAUDE_CALLBACK = "https://claude.ai/api/mcp/auth_callback"
CLIENT_ID = "test-client.apps.googleusercontent.com"
SECRET = "x" * 44


@pytest.fixture
def anyio_backend():
    return "asyncio"


def make_settings(**overrides) -> Settings:
    values = dict(
        google_client_id=CLIENT_ID,
        google_client_secret="google-secret",
        issuer_url=ISSUER,
        allowed_email_domains=frozenset({"poetic.io"}),
        allowed_redirect_uris=frozenset({CLAUDE_CALLBACK}),
        kv_url="redis://unused",
        encryption_secret=SECRET,
    )
    values.update(overrides)
    return Settings(**values)


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def make_id_token(email: str, hd: str | None, **claims) -> str:
    payload = {
        "iss": "https://accounts.google.com",
        "aud": CLIENT_ID,
        "sub": hashlib.sha1(email.encode()).hexdigest(),
        "email": email,
        "email_verified": True,
        "exp": int(time.time()) + 3600,
        **claims,
    }
    if hd:
        payload["hd"] = hd
    return ".".join(
        [_b64(b'{"alg":"RS256"}'), _b64(json.dumps(payload).encode()), _b64(b"sig")]
    )


class FakeGoogle:
    """Stands in for Google's token and revoke endpoints."""

    def __init__(self) -> None:
        self.email = "alice@poetic.io"
        self.hd: str | None = "poetic.io"
        self.extra_claims: dict = {}
        self.refresh_ok = True
        # (status, json) to answer refresh checks with, overriding refresh_ok.
        self.refresh_response: tuple[int, dict] | None = None
        self.return_refresh_token = True
        self.delay = 0.0  # seconds before each answer, to force overlapping requests
        self.revoked: list[str] = []
        self.calls: list[dict] = []

    async def handler(self, request: httpx.Request) -> httpx.Response:
        if self.delay:
            await asyncio.sleep(self.delay)
        form = dict(parse_qs(request.content.decode()))
        form = {k: v[0] for k, v in form.items()}
        self.calls.append({"url": str(request.url), **form})
        if request.url.path == "/revoke":
            self.revoked.append(form.get("token", ""))
            return httpx.Response(200)
        if form.get("grant_type") == "authorization_code":
            body = {
                "access_token": "g-access",
                "expires_in": 3599,
                "id_token": make_id_token(self.email, self.hd, **self.extra_claims),
            }
            if self.return_refresh_token:
                body["refresh_token"] = f"g-refresh-{self.email}"
            return httpx.Response(200, json=body)
        if form.get("grant_type") == "refresh_token":
            if self.refresh_response is not None:
                status, body = self.refresh_response
                return httpx.Response(status, json=body)
            if self.refresh_ok:
                return httpx.Response(200, json={"access_token": "g-access-2", "expires_in": 3599})
            return httpx.Response(400, json={"error": "invalid_grant"})
        return httpx.Response(400, json={"error": "unsupported_grant_type"})

    def factory(self):
        return httpx.AsyncClient(transport=httpx.MockTransport(self.handler))


def make_mcp_server() -> FastMCP:
    server = FastMCP("test-gsc")

    @server.tool()
    def list_properties() -> str:
        """Stand-in for an upstream tool."""
        return "sc-domain:example.com"

    @server.tool()
    def reauthenticate() -> str:
        """Must be removed by the wrapper."""
        return "should not be callable"

    return server


@contextlib.asynccontextmanager
async def running_app(redis_server, google: FakeGoogle, mcp_server=None, **settings):
    store = SessionStore(fakeredis.FakeAsyncRedis(server=redis_server), SECRET)
    app = build_app(
        make_settings(**settings),
        store,
        mcp_server=mcp_server or make_mcp_server(),
        http_factory=google.factory,
    )
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url=ISSUER) as client:
            yield client


async def start_sign_in(client: httpx.AsyncClient) -> tuple[str, str, str]:
    """Registers a client like claude.ai does and starts authorization.

    Returns (client_id, code_verifier, google_state).
    """
    reg = await client.post(
        "/register",
        json={
            "client_name": "Claude",
            "redirect_uris": [CLAUDE_CALLBACK],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        },
    )
    assert reg.status_code == 201, reg.text
    client_id = reg.json()["client_id"]
    verifier = secrets.token_urlsafe(48)
    challenge = _b64(hashlib.sha256(verifier.encode()).digest())
    auth = await client.get(
        "/authorize",
        params={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": CLAUDE_CALLBACK,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "claude-state",
            "resource": RESOURCE,
        },
    )
    assert auth.status_code == 302, auth.text
    google_url = urlparse(auth.headers["location"])
    assert google_url.netloc == "accounts.google.com"
    google_params = parse_qs(google_url.query)
    assert google_params["hd"] == ["poetic.io"]
    assert google_params["scope"] == ["openid email"]
    return client_id, verifier, google_params["state"][0]


async def finish_sign_in(client, google_state: str) -> dict:
    callback = await client.get("/oauth/callback", params={"state": google_state, "code": "g-code"})
    assert callback.status_code == 302, callback.text
    location = urlparse(callback.headers["location"])
    assert f"{location.scheme}://{location.netloc}{location.path}" == CLAUDE_CALLBACK
    return {k: v[0] for k, v in parse_qs(location.query).items()}


async def sign_in(client) -> tuple[str, dict]:
    client_id, verifier, state = await start_sign_in(client)
    result = await finish_sign_in(client, state)
    assert result["state"] == "claude-state"
    token = await client.post(
        "/token",
        data={
            "grant_type": "authorization_code",
            "code": result["code"],
            "redirect_uri": CLAUDE_CALLBACK,
            "client_id": client_id,
            "code_verifier": verifier,
        },
    )
    assert token.status_code == 200, token.text
    return client_id, token.json()


async def mcp_call(client, access_token: str | None, method: str, params: dict | None = None):
    headers = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
    if access_token:
        headers["Authorization"] = f"Bearer {access_token}"
    response = await client.post(
        "/mcp",
        headers=headers,
        json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
    )
    if response.status_code != 200:
        return response, None
    if response.headers["content-type"].startswith("text/event-stream"):
        data = [line[5:].strip() for line in response.text.splitlines() if line.startswith("data:")]
        return response, json.loads(data[-1])
    return response, response.json()


INIT_PARAMS = {
    "protocolVersion": "2025-06-18",
    "capabilities": {},
    "clientInfo": {"name": "test", "version": "0"},
}


# ---------------------------------------------------------------- discovery
@pytest.mark.anyio
async def test_discovery_and_unauthenticated_requests():
    async with running_app(fakeredis.FakeServer(), FakeGoogle()) as client:
        meta = (await client.get("/.well-known/oauth-authorization-server")).json()
        assert meta["issuer"].rstrip("/") == ISSUER
        assert meta["registration_endpoint"] == f"{ISSUER}/register"
        resource = (await client.get("/.well-known/oauth-protected-resource/mcp")).json()
        assert resource["resource"] == RESOURCE
        assert (await client.get("/healthz")).status_code == 200

        response, _ = await mcp_call(client, None, "initialize", INIT_PARAMS)
        assert response.status_code == 401
        assert "resource_metadata=" in response.headers["www-authenticate"]

        response, _ = await mcp_call(client, "made-up-token", "tools/list")
        assert response.status_code == 401


# ---------------------------------------------------------------- happy path
@pytest.mark.anyio
async def test_full_sign_in_and_tool_listing():
    google = FakeGoogle()
    async with running_app(fakeredis.FakeServer(), google) as client:
        _, tokens = await sign_in(client)
        assert tokens["token_type"] == "Bearer"
        assert tokens["refresh_token"]

        response, body = await mcp_call(client, tokens["access_token"], "initialize", INIT_PARAMS)
        assert response.status_code == 200, response.text
        assert body["result"]["serverInfo"]["name"] == "test-gsc"

        _, body = await mcp_call(client, tokens["access_token"], "tools/list")
        names = {tool["name"] for tool in body["result"]["tools"]}
        assert "list_properties" in names
        assert "reauthenticate" not in names


@pytest.mark.anyio
async def test_auth_code_is_single_use():
    async with running_app(fakeredis.FakeServer(), FakeGoogle()) as client:
        client_id, verifier, state = await start_sign_in(client)
        result = await finish_sign_in(client, state)
        form = {
            "grant_type": "authorization_code",
            "code": result["code"],
            "redirect_uri": CLAUDE_CALLBACK,
            "client_id": client_id,
            "code_verifier": verifier,
        }
        assert (await client.post("/token", data=form)).status_code == 200
        assert (await client.post("/token", data=form)).status_code == 400
        # The Google state is single use too.
        replay = await client.get("/oauth/callback", params={"state": state, "code": "g-code"})
        assert replay.status_code == 400


# ------------------------------------------------------------ domain policy
@pytest.mark.anyio
@pytest.mark.parametrize(
    "email,hd,claims",
    [
        ("bob@gmail.com", None, {}),  # personal account
        ("eve@otherco.com", "otherco.com", {}),  # another Workspace
        ("mallory@poetic.io", "otherco.com", {}),  # hd mismatch
        ("alice@poetic.io", None, {}),  # no hosted domain claim
        ("alice@poetic.io", "poetic.io", {"email_verified": False}),
        ("alice@poetic.io", "poetic.io", {"aud": "someone-else"}),
        ("alice@poetic.io", "poetic.io", {"iss": "https://evil.example"}),
    ],
)
async def test_sign_in_denied(email, hd, claims):
    google = FakeGoogle()
    google.email, google.hd, google.extra_claims = email, hd, claims
    async with running_app(fakeredis.FakeServer(), google) as client:
        _, _, state = await start_sign_in(client)
        result = await finish_sign_in(client, state)
        assert result["error"] == "access_denied"
        assert "code" not in result
        # The Google token obtained for the denied account is revoked.
        assert google.revoked == [f"g-refresh-{email}"]


@pytest.mark.anyio
async def test_unlisted_redirect_uri_cannot_register():
    async with running_app(fakeredis.FakeServer(), FakeGoogle()) as client:
        reg = await client.post(
            "/register",
            json={
                "redirect_uris": ["https://attacker.example/callback"],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
            },
        )
        assert reg.status_code == 400
        assert reg.json()["error"] == "invalid_redirect_uri"


# -------------------------------------------------------------- refresh
@pytest.mark.anyio
async def test_refresh_rotates_tokens():
    google = FakeGoogle()
    async with running_app(fakeredis.FakeServer(), google) as client:
        client_id, tokens = await sign_in(client)
        form = {"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"], "client_id": client_id}
        refreshed = await client.post("/token", data=form)
        assert refreshed.status_code == 200, refreshed.text
        new = refreshed.json()

        assert (await mcp_call(client, tokens["access_token"], "tools/list"))[0].status_code == 401
        assert (await mcp_call(client, new["access_token"], "tools/list"))[0].status_code == 200
        # The new refresh token works in turn.
        form2 = {**form, "refresh_token": new["refresh_token"]}
        assert (await client.post("/token", data=form2)).status_code == 200


@pytest.mark.anyio
async def test_spent_refresh_token_fails_after_grace_window(monkeypatch):
    monkeypatch.setattr(oauth_provider, "REFRESH_GRACE_SECONDS", 1)
    async with running_app(fakeredis.FakeServer(), FakeGoogle()) as client:
        client_id, tokens = await sign_in(client)
        form = {"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"], "client_id": client_id}
        first = await client.post("/token", data=form)
        assert first.status_code == 200
        # A retry inside the grace window gets the same pair, not a new one.
        retry = await client.post("/token", data=form)
        assert retry.status_code == 200
        assert retry.json()["refresh_token"] == first.json()["refresh_token"]
        await asyncio.sleep(1.3)
        late = await client.post("/token", data=form)
        assert late.status_code == 400
        assert late.json()["error"] == "invalid_grant"


@pytest.mark.anyio
async def test_revoking_just_rotated_token_ends_new_session_too():
    async with running_app(fakeredis.FakeServer(), FakeGoogle()) as client:
        client_id, tokens = await sign_in(client)
        form = {"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"], "client_id": client_id}
        new = (await client.post("/token", data=form)).json()
        revoke = await client.post(
            "/revoke",
            data={"token": tokens["refresh_token"], "client_id": client_id, "client_secret": ""},
        )
        assert revoke.status_code == 200
        assert (await mcp_call(client, new["access_token"], "tools/list"))[0].status_code == 401
        assert (await client.post("/token", data={**form, "refresh_token": new["refresh_token"]})).status_code == 400
        assert (await client.post("/token", data=form)).status_code == 400


@pytest.mark.anyio
async def test_refresh_racing_revoke_does_not_survive():
    """A refresh that loaded the token just before a revoke ended it must not
    produce a working session (e.g. a stolen token used as the user
    disconnects)."""
    redis_server = fakeredis.FakeServer()
    google = FakeGoogle()
    async with running_app(redis_server, google) as client:
        client_id, tokens = await sign_in(client)
        store = SessionStore(fakeredis.FakeAsyncRedis(server=redis_server), SECRET)
        provider = oauth_provider.KVGoogleOAuthProvider(make_settings(), store, http_factory=google.factory)
        client_info = await provider.get_client(client_id)
        loaded = await provider.load_refresh_token(client_info, tokens["refresh_token"])
        await provider.revoke_token(loaded)  # completes while the refresh is in flight
        with pytest.raises(oauth_provider.TokenError):
            await provider.exchange_refresh_token(client_info, loaded, [])
        # Nothing usable or left over from the aborted rotation.
        assert (await mcp_call(client, tokens["access_token"], "tools/list"))[0].status_code == 401
        assert not await store.exists(SessionStore.token_key("refresh_grace", tokens["refresh_token"]))


@pytest.mark.anyio
async def test_grace_retry_fails_once_google_rejects_account():
    google = FakeGoogle()
    async with running_app(fakeredis.FakeServer(), google) as client:
        client_id, tokens = await sign_in(client)
        form = {"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"], "client_id": client_id}
        new = (await client.post("/token", data=form)).json()
        google.refresh_ok = False  # user disabled in Workspace
        ended = await client.post("/token", data={**form, "refresh_token": new["refresh_token"]})
        assert ended.json()["error"] == "invalid_grant"
        # Replaying the previous token inside its grace window must not
        # hand back the ended session.
        replay = await client.post("/token", data=form)
        assert replay.status_code == 400
        assert replay.json()["error"] == "invalid_grant"


@pytest.mark.anyio
async def test_concurrent_refreshes_both_succeed():
    google = FakeGoogle()
    async with running_app(fakeredis.FakeServer(), google) as client:
        client_id, tokens = await sign_in(client)
        form = {"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"], "client_id": client_id}
        google.delay = 0.2
        a, b = await asyncio.gather(client.post("/token", data=form), client.post("/token", data=form))
        assert (a.status_code, b.status_code) == (200, 200), (a.text, b.text)
        # Both requests got past loading the token (a true race, not the
        # grace path for a later retry).
        assert sum(c.get("grant_type") == "refresh_token" for c in google.calls) == 2
        assert a.json()["access_token"] == b.json()["access_token"]
        assert (await mcp_call(client, a.json()["access_token"], "tools/list"))[0].status_code == 200


@pytest.mark.anyio
@pytest.mark.parametrize(
    "status,body",
    [
        (429, {"error": "rate_limit_exceeded"}),
        (401, {"error": "invalid_client"}),
        (400, {"error": "unauthorized_client"}),
        (503, {"error": "backend_error"}),
        (403, {}),
    ],
)
async def test_refresh_keeps_session_when_google_cannot_answer(status, body):
    """Only invalid_grant signs a user out; outages and misconfig do not."""
    google = FakeGoogle()
    async with running_app(fakeredis.FakeServer(), google) as client:
        client_id, tokens = await sign_in(client)
        form = {"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"], "client_id": client_id}
        google.refresh_response = (status, body)
        failed = await client.post("/token", data=form)
        assert failed.status_code == 400
        assert failed.json()["error"] == "invalid_request"
        # Still signed in, and the same refresh token works once Google recovers.
        assert (await mcp_call(client, tokens["access_token"], "tools/list"))[0].status_code == 200
        google.refresh_response = None
        assert (await client.post("/token", data=form)).status_code == 200


@pytest.mark.anyio
async def test_sign_in_refused_without_google_refresh_token():
    google = FakeGoogle()
    google.return_refresh_token = False
    async with running_app(fakeredis.FakeServer(), google) as client:
        _, _, state = await start_sign_in(client)
        result = await finish_sign_in(client, state)
        assert result["error"] == "server_error"
        assert "code" not in result


@pytest.mark.anyio
async def test_refresh_fails_when_google_rejects_account():
    """Simulates a user disabled in Google Workspace."""
    google = FakeGoogle()
    async with running_app(fakeredis.FakeServer(), google) as client:
        client_id, tokens = await sign_in(client)
        google.refresh_ok = False
        form = {"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"], "client_id": client_id}
        response = await client.post("/token", data=form)
        assert response.status_code == 400
        assert response.json()["error"] == "invalid_grant"
        assert (await mcp_call(client, tokens["access_token"], "tools/list"))[0].status_code == 401


@pytest.mark.anyio
async def test_revoke_ends_session():
    google = FakeGoogle()
    async with running_app(fakeredis.FakeServer(), google) as client:
        client_id, tokens = await sign_in(client)
        # mcp 1.27's revoke handler requires the client_secret field even for
        # public ("none") clients; an empty value is accepted for them.
        response = await client.post(
            "/revoke",
            data={"token": tokens["access_token"], "client_id": client_id, "client_secret": ""},
        )
        assert response.status_code == 200, response.text
        assert (await mcp_call(client, tokens["access_token"], "tools/list"))[0].status_code == 401
        refresh = await client.post(
            "/token",
            data={"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"], "client_id": client_id},
        )
        assert refresh.status_code == 400
        # Only this MCP session ends; the user's Google grant (shared with
        # their other sessions) is not revoked.
        assert google.revoked == []


@pytest.mark.anyio
async def test_revoke_by_refresh_token_ends_session():
    google = FakeGoogle()
    async with running_app(fakeredis.FakeServer(), google) as client:
        client_id, tokens = await sign_in(client)
        response = await client.post(
            "/revoke",
            data={
                "token": tokens["refresh_token"],
                "token_type_hint": "refresh_token",
                "client_id": client_id,
                "client_secret": "",
            },
        )
        assert response.status_code == 200, response.text
        assert (await mcp_call(client, tokens["access_token"], "tools/list"))[0].status_code == 401
        assert google.revoked == []


@pytest.mark.anyio
async def test_resource_must_be_this_server():
    async with running_app(fakeredis.FakeServer(), FakeGoogle()) as client:
        reg = await client.post(
            "/register",
            json={"redirect_uris": [CLAUDE_CALLBACK], "token_endpoint_auth_method": "none"},
        )
        auth = await client.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": reg.json()["client_id"],
                "redirect_uri": CLAUDE_CALLBACK,
                "code_challenge": "x" * 43,
                "code_challenge_method": "S256",
                "state": "s",
                "resource": "https://other.example/mcp",
            },
        )
        assert auth.status_code == 302
        assert parse_qs(urlparse(auth.headers["location"]).query)["error"] == ["invalid_request"]


@pytest.mark.anyio
async def test_access_token_for_other_resource_is_rejected():
    redis_server = fakeredis.FakeServer()
    async with running_app(redis_server, FakeGoogle()) as client:
        _, tokens = await sign_in(client)
        store = SessionStore(fakeredis.FakeAsyncRedis(server=redis_server), SECRET)
        key = SessionStore.token_key("access", tokens["access_token"])
        record = await store.get(key)
        record["resource"] = "https://other.example/mcp"
        await store.put(key, record, 60)
        assert (await mcp_call(client, tokens["access_token"], "tools/list"))[0].status_code == 401


@pytest.mark.anyio
async def test_loopback_redirect_can_register():
    async with running_app(fakeredis.FakeServer(), FakeGoogle()) as client:
        reg = await client.post(
            "/register",
            json={"redirect_uris": ["http://localhost:51234/callback"], "token_endpoint_auth_method": "none"},
        )
        assert reg.status_code == 201, reg.text


# ------------------------------------------------------------ rate limits
@pytest.mark.anyio
async def test_rate_limits_per_ip_and_global():
    calls = []

    async def ok_app(scope, receive, send):
        calls.append(scope["client"][0])
        # A request with "bad" in the query is a client error.
        status = 400 if b"bad" in scope["query_string"] else 200
        await JSONResponse({}, status_code=status)(scope, receive, send)

    limiter = RateLimitMiddleware(ok_app, limits={"/register": ((2, 60, True), (3, 3600, False))})
    transport = httpx.ASGITransport(app=limiter, client=("1.1.1.1", 1))
    async with httpx.AsyncClient(transport=transport, base_url=ISSUER) as c1:
        # Rejected requests don't use up the budget.
        assert [(await c1.post("/register?bad=1")).status_code for _ in range(5)] == [400] * 5
        assert [(await c1.post("/register")).status_code for _ in range(3)] == [200, 200, 429]
    transport = httpx.ASGITransport(app=limiter, client=("2.2.2.2", 1))
    async with httpx.AsyncClient(transport=transport, base_url=ISSUER) as c2:
        # One left in the global budget, then the global cap applies.
        assert [(await c2.post("/register")).status_code for _ in range(2)] == [200, 429]
        assert (await c2.get("/healthz")).status_code == 200  # unlimited path
    assert len(calls) == 9


def test_access_log_redacts_callback_query():
    record = logging.LogRecord(
        "uvicorn.access", logging.INFO, __file__, 1, '%s - "%s %s HTTP/%s" %d',
        ("1.2.3.4:5", "GET", "/oauth/callback?state=abc&code=4/secret", "1.1", 302), None,
    )
    RedactCallbackQueryFilter().filter(record)
    message = record.getMessage()
    assert "secret" not in message and "state=abc" not in message
    assert "/oauth/callback?[redacted]" in message


# ----------------------------------------------------------- persistence
@pytest.mark.anyio
async def test_sessions_and_registration_survive_restart():
    """The reason for Key Value: a redeploy must not sign anyone out."""
    redis_server = fakeredis.FakeServer()
    google = FakeGoogle()
    async with running_app(redis_server, google) as client:
        client_id, tokens = await sign_in(client)

    # "Redeploy": brand-new app, provider and MCP server; same Key Value.
    async with running_app(redis_server, google) as client:
        assert (await mcp_call(client, tokens["access_token"], "tools/list"))[0].status_code == 200
        refreshed = await client.post(
            "/token",
            data={"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"], "client_id": client_id},
        )
        assert refreshed.status_code == 200, refreshed.text
        # The connector's registration still exists, so new sign-ins work
        # without re-adding the connector.
        auth = await client.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": CLAUDE_CALLBACK,
                "code_challenge": _b64(hashlib.sha256(b"v" * 43).digest()),
                "code_challenge_method": "S256",
            },
        )
        assert auth.status_code == 302


@pytest.mark.anyio
async def test_storage_is_encrypted_and_tokens_hashed():
    redis_server = fakeredis.FakeServer()
    async with running_app(redis_server, FakeGoogle()) as client:
        _, tokens = await sign_in(client)
    raw = fakeredis.FakeAsyncRedis(server=redis_server)
    keys = await raw.keys("*")
    assert keys
    dump = b"".join(keys)
    for key in keys:
        dump += await raw.get(key) or b""
    assert tokens["access_token"].encode() not in dump
    assert tokens["refresh_token"].encode() not in dump
    assert b"g-refresh-alice@poetic.io" not in dump
    assert b"alice@poetic.io" not in dump
    for key in keys:
        assert await raw.ttl(key) > 0, f"{key!r} has no TTL"


@pytest.mark.anyio
async def test_wrong_encryption_key_reads_as_signed_out():
    redis_server = fakeredis.FakeServer()
    async with running_app(redis_server, FakeGoogle()) as client:
        _, tokens = await sign_in(client)
    store = SessionStore(fakeredis.FakeAsyncRedis(server=redis_server), "y" * 44)
    assert await store.get(SessionStore.token_key("access", tokens["access_token"])) is None


# ----------------------------------------------------- the real upstream
@pytest.mark.anyio
async def test_wraps_real_upstream_server():
    """Fails loudly if an upstream merge renames what the wrapper relies on."""
    os.environ.setdefault("GSC_SKIP_OAUTH", "true")
    from gsc_server import mcp as upstream

    async with running_app(fakeredis.FakeServer(), FakeGoogle(), mcp_server=upstream) as client:
        _, tokens = await sign_in(client)
        _, body = await mcp_call(client, tokens["access_token"], "tools/list")
        names = {tool["name"] for tool in body["result"]["tools"]}
        assert {"list_properties", "get_search_analytics"} <= names
        assert "reauthenticate" not in names


# --------------------------------------------------------------- config
BASE_ENV = {
    "GOOGLE_OAUTH_CLIENT_ID": CLIENT_ID,
    "GOOGLE_OAUTH_CLIENT_SECRET": "s",
    "POETIC_ALLOWED_EMAIL_DOMAINS": "poetic.io",
    "POETIC_KV_URL": "redis://red-abc:6379",
    "POETIC_TOKEN_ENCRYPTION_KEY": SECRET,
    "RENDER_EXTERNAL_URL": "https://gsc-mcp.onrender.com",
}


def test_config_defaults_issuer_to_render_url():
    settings = Settings.from_env(BASE_ENV)
    assert settings.issuer_url == "https://gsc-mcp.onrender.com"
    assert settings.resource_url == "https://gsc-mcp.onrender.com/mcp"
    assert settings.callback_url == "https://gsc-mcp.onrender.com/oauth/callback"
    assert settings.port == 10000


def test_config_custom_domain_overrides_render_url():
    env = {**BASE_ENV, "POETIC_ISSUER_URL": "https://gsc.poetic.io/"}
    assert Settings.from_env(env).issuer_url == "https://gsc.poetic.io"


@pytest.mark.parametrize(
    "missing",
    ["GOOGLE_OAUTH_CLIENT_ID", "POETIC_ALLOWED_EMAIL_DOMAINS", "POETIC_KV_URL", "POETIC_TOKEN_ENCRYPTION_KEY"],
)
def test_config_fails_closed_when_required_value_missing(missing):
    env = {k: v for k, v in BASE_ENV.items() if k != missing}
    with pytest.raises(ConfigError, match=missing):
        Settings.from_env(env)


@pytest.mark.parametrize(
    "key,value",
    [
        ("POETIC_ISSUER_URL", "http://gsc.poetic.io"),
        ("POETIC_ISSUER_URL", "https://gsc.poetic.io/mcp"),
        ("POETIC_TOKEN_ENCRYPTION_KEY", "short"),
        ("POETIC_ALLOWED_EMAIL_DOMAINS", " , "),
        ("POETIC_ALLOWED_EMAIL_DOMAINS", "poetic.io,@"),
        ("POETIC_ALLOWED_EMAIL_DOMAINS", "poetic.io, @ "),
        ("POETIC_ALLOWED_EMAIL_DOMAINS", "poetic"),
        ("POETIC_ALLOWED_EMAIL_DOMAINS", "*.poetic.io"),
        ("POETIC_ALLOWED_REDIRECT_URIS", "http://example.com/cb"),
    ],
)
def test_config_rejects_unsafe_values(key, value):
    with pytest.raises(ConfigError):
        Settings.from_env({**BASE_ENV, key: value})


def test_config_domain_list_is_normalized():
    env = {**BASE_ENV, "POETIC_ALLOWED_EMAIL_DOMAINS": " @Poetic.io , other.co.uk,"}
    assert Settings.from_env(env).allowed_email_domains == frozenset({"poetic.io", "other.co.uk"})


@pytest.mark.anyio
async def test_property_sync_runs_with_app_and_stops_on_shutdown():
    from poetic import property_sync as ps

    added = []

    class Client:
        def verified_resources(self):
            return [{"site": {"identifier": "a.com", "type": "INET_DOMAIN"}}]

        def property_levels(self):
            return {}

        def add_property(self, url):
            added.append(url)

    sync = ps.PropertySync(lambda: Client(), interval_seconds=3600, first_run_delay_seconds=0)
    store = SessionStore(fakeredis.FakeAsyncRedis(), SECRET)
    app = build_app(
        make_settings(), store, mcp_server=make_mcp_server(),
        http_factory=FakeGoogle().factory, sync=sync,
    )
    async with app.router.lifespan_context(app):
        for _ in range(100):
            if added:
                break
            await asyncio.sleep(0.01)
    assert added == ["sc-domain:a.com"]
