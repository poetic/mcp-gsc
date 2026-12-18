"""Entrypoint: upstream mcp-gsc behind Google sign-in, over Streamable HTTP.

Run with ``python -m poetic.app``. The upstream server object is imported
from gsc_server.py unchanged; this module only wraps it. Upstream's own
``main()`` (stdio/SSE) is not used.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import math
import os
import time
from collections import OrderedDict, deque
from typing import Any, Mapping, Optional

from mcp.server.auth.middleware.auth_context import AuthContextMiddleware
from mcp.server.auth.middleware.bearer_auth import (
    BearerAuthBackend,
    RequireAuthMiddleware,
)
from mcp.server.auth.provider import ProviderTokenVerifier
from mcp.server.auth.routes import (
    build_resource_metadata_url,
    create_auth_routes,
    create_protected_resource_routes,
)
from mcp.server.auth.settings import ClientRegistrationOptions, RevocationOptions
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import AnyHttpUrl
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.authentication import AuthenticationMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from poetic import google_identity as gid
from poetic import property_sync
from poetic.config import MCP_PATH, OAUTH_CALLBACK_PATH, Settings
from poetic.oauth_provider import MCP_SCOPE, KVGoogleOAuthProvider
from poetic.store import SessionStore

logger = logging.getLogger("poetic")

# Upstream tools that cannot work on a headless server.
_UNSUPPORTED_UPSTREAM_TOOLS = ("reauthenticate",)

# path -> rules of (max requests, window seconds, per client IP?). A rule that
# is not per-IP is one shared budget for everyone: it caps how many client
# registrations can pile up in Key Value however the IPs look (500/hour for
# 7 days is roughly 60 MB at most).
# Only requests that succeed (status < 400) use up a budget, so junk requests
# (unknown client_id, bad state, invalid token) cannot lock out real users.
# The limits exist to bound Key Value writes and calls to Google, not to stop
# guessing: every token and code is 256 random bits. Behind Render's proxy
# all users usually share one apparent IP, hence the generous numbers.
_RateRule = tuple[int, int, bool]
_RATE_LIMITS: dict[str, tuple[_RateRule, ...]] = {
    "/register": ((20, 60, True), (500, 3600, False)),
    "/authorize": ((300, 60, True),),
    "/token": ((3000, 60, True),),
    "/revoke": ((300, 60, True),),
    OAUTH_CALLBACK_PATH: ((300, 60, True),),
}
_MAX_BUCKETS = 10000
_ALL_CLIENTS = "*"


class _SessionManagerApp:
    """ASGI adapter for the upstream server's Streamable HTTP session manager."""

    def __init__(self, session_manager: Any) -> None:
        self.session_manager = session_manager

    async def __call__(self, scope, receive, send) -> None:
        await self.session_manager.handle_request(scope, receive, send)


class RateLimitMiddleware:
    """Sliding-window limits on the OAuth endpoints (see _RATE_LIMITS).

    Per-IP rules use the peer address uvicorn reports. Behind Render's proxy
    that is the proxy unless uvicorn trusts X-Forwarded-For
    (FORWARDED_ALLOW_IPS), so by default the per-IP limits are effectively
    company-wide.
    """

    def __init__(
        self, app, limits: Optional[Mapping[str, tuple[_RateRule, ...]]] = None
    ) -> None:
        self.app = app
        self.limits = dict(_RATE_LIMITS if limits is None else limits)
        self._buckets: OrderedDict[tuple[str, str, int], deque[float]] = OrderedDict()

    def _evict_idle(self, now: float) -> None:
        idle = [
            key
            for key, bucket in self._buckets.items()
            if not bucket or bucket[-1] <= now - key[2]
        ]
        for key in idle:
            self._buckets.pop(key, None)

    def _check(self, path: str, ip: str) -> tuple[Optional[int], list]:
        """Returns (retry_after if limited, buckets to charge on success)."""
        rules = self.limits.get(path)
        if not rules:
            return None, []
        now = time.monotonic()
        buckets = []
        for limit, window, per_ip in rules:
            key = (path, ip if per_ip else _ALL_CLIENTS, window)
            bucket = self._buckets.get(key)
            if bucket is None:
                if len(self._buckets) >= _MAX_BUCKETS:
                    self._evict_idle(now)
                if len(self._buckets) >= _MAX_BUCKETS:
                    # Too many distinct IPs at once: treat the request as one
                    # more hit on the shared budget rather than refusing it.
                    key = (path, _ALL_CLIENTS, window)
                    bucket = self._buckets.setdefault(key, deque())
                else:
                    bucket = self._buckets[key] = deque()
            while bucket and bucket[0] <= now - window:
                bucket.popleft()
            if len(bucket) >= limit:
                return max(1, math.ceil(bucket[0] + window - now)), []
            buckets.append((key, bucket))
        return None, buckets

    def _charge(self, buckets: list) -> None:
        now = time.monotonic()
        for key, bucket in buckets:
            bucket.append(now)
            if key in self._buckets:
                self._buckets.move_to_end(key)

    async def __call__(self, scope, receive, send) -> None:
        if scope.get("type") != "http" or (scope.get("method") or "").upper() == "OPTIONS":
            await self.app(scope, receive, send)
            return
        client = scope.get("client")
        ip = str(client[0]) if client else "unknown"
        retry_after, buckets = self._check(scope.get("path", ""), ip)
        if retry_after is None:
            if not buckets:
                await self.app(scope, receive, send)
                return
            status = 500

            async def send_and_watch(message) -> None:
                nonlocal status
                if message["type"] == "http.response.start":
                    status = message["status"]
                await send(message)

            try:
                await self.app(scope, receive, send_and_watch)
            finally:
                if status < 400:
                    self._charge(buckets)
            return
        response = JSONResponse(
            {"error": "temporarily_unavailable", "error_description": "Rate limit exceeded. Retry shortly."},
            status_code=429,
            headers={"Retry-After": str(retry_after), "Cache-Control": "no-store"},
        )
        await response(scope, receive, send)


def _prepare_upstream_server(mcp_server: Any) -> Any:
    """Configures the upstream FastMCP object and returns its session manager."""
    mcp_server.settings.stateless_http = True
    mcp_server.settings.streamable_http_path = MCP_PATH
    # Every /mcp request must carry a bearer token this server issued, so
    # there are no ambient browser credentials for DNS rebinding to abuse.
    # Host checking is therefore unnecessary (and would reject Render's host).
    mcp_server.settings.transport_security = TransportSecuritySettings(
        enable_dns_rebinding_protection=False
    )
    for name in _UNSUPPORTED_UPSTREAM_TOOLS:
        with contextlib.suppress(Exception):
            mcp_server.remove_tool(name)
    mcp_server.streamable_http_app()  # creates the session manager
    return mcp_server.session_manager


def build_app(
    settings: Settings,
    store: SessionStore,
    mcp_server: Any = None,
    http_factory: gid.HttpClientFactory = gid.default_http_client,
    sync: Optional[property_sync.PropertySync] = None,
) -> Starlette:
    if mcp_server is None:
        from gsc_server import mcp as mcp_server  # upstream, unmodified

    session_manager = _prepare_upstream_server(mcp_server)
    provider = KVGoogleOAuthProvider(settings, store, http_factory=http_factory)
    issuer = AnyHttpUrl(settings.issuer_url)
    resource = AnyHttpUrl(settings.resource_url)

    async def healthz(_: Request) -> JSONResponse:
        return JSONResponse({"status": "ok"})

    routes = [
        *create_auth_routes(
            provider=provider,
            issuer_url=issuer,
            client_registration_options=ClientRegistrationOptions(
                enabled=True, valid_scopes=[MCP_SCOPE], default_scopes=[MCP_SCOPE]
            ),
            revocation_options=RevocationOptions(enabled=True),
        ),
        *create_protected_resource_routes(
            resource_url=resource,
            authorization_servers=[issuer],
            scopes_supported=[MCP_SCOPE],
            resource_name="Google Search Console (Poetic)",
        ),
        Route(OAUTH_CALLBACK_PATH, endpoint=provider.handle_oauth_callback, methods=["GET"]),
        Route("/healthz", endpoint=healthz, methods=["GET"]),
        Route(
            MCP_PATH,
            endpoint=RequireAuthMiddleware(
                _SessionManagerApp(session_manager),
                [MCP_SCOPE],
                build_resource_metadata_url(resource),
            ),
        ),
    ]

    @contextlib.asynccontextmanager
    async def lifespan(_app: Starlette):
        try:
            await store.ping()
        except Exception as exc:  # fail fast with a clear message
            raise RuntimeError(f"Cannot reach the Key Value store (POETIC_KV_URL): {exc}") from exc
        sync_task = asyncio.create_task(sync.run_forever()) if sync else None
        try:
            async with session_manager.run():
                logger.info(
                    "GSC MCP ready at %s (sign-in limited to %s)",
                    settings.resource_url,
                    ", ".join(sorted(settings.allowed_email_domains)),
                )
                yield
        finally:
            if sync_task is not None:
                sync_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await sync_task
            await store.close()

    app = Starlette(
        routes=routes,
        middleware=[
            Middleware(
                AuthenticationMiddleware,
                backend=BearerAuthBackend(ProviderTokenVerifier(provider)),
            ),
            Middleware(AuthContextMiddleware),
        ],
        lifespan=lifespan,
    )
    app.add_middleware(RateLimitMiddleware)
    return app


class RedactCallbackQueryFilter(logging.Filter):
    """Drops the query string of /oauth/callback from uvicorn access logs.

    It carries Google's one-time authorization code and our state value.
    uvicorn's access record args are (client, method, path, http_version,
    status).
    """

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if isinstance(args, tuple) and len(args) >= 3 and isinstance(args[2], str):
            path = args[2]
            if path.startswith(OAUTH_CALLBACK_PATH + "?"):
                record.args = (*args[:2], OAUTH_CALLBACK_PATH + "?[redacted]", *args[3:])
        return True


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    logging.getLogger("uvicorn.access").addFilter(RedactCallbackQueryFilter())
    # Upstream reads these at import time. A browser-based OAuth flow cannot
    # run on a server, so force service-account auth unless told otherwise.
    os.environ.setdefault("GSC_SKIP_OAUTH", "true")
    if not (os.environ.get("GSC_CREDENTIALS") or os.environ.get("GSC_CREDENTIALS_PATH")):
        logger.warning("GSC_CREDENTIALS is not set: Search Console tools will fail until it is.")

    import uvicorn
    from redis.asyncio import Redis

    settings = Settings.from_env()
    redis = Redis.from_url(
        settings.kv_url,
        socket_timeout=5,
        socket_connect_timeout=5,
        health_check_interval=30,
    )
    store = SessionStore(redis, settings.encryption_secret)
    app = build_app(settings, store, sync=property_sync.from_env())
    uvicorn.run(app, host=settings.host, port=settings.port)


if __name__ == "__main__":
    main()
