"""MCP OAuth 2.1 authorization server that signs users in with Google.

Modelled on google-analytics-mcp's ``analytics_mcp/oauth.py``, with three
differences:

* State lives in Render Key Value (see store.py), so redeploys and restarts
  do not sign anyone out or forget the connector's client registration.
* Google is used for identity only: sign-in is limited to allowed Workspace
  email domains, and Search Console calls use the shared service account.
* Tokens handed to MCP clients are opaque random strings; storage keys are
  hashes of them.
"""

from __future__ import annotations

import logging
import secrets
import time
from typing import Optional
from urllib.parse import urlparse

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    RefreshToken,
    RegistrationError,
    TokenError,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import AnyHttpUrl, AnyUrl, ValidationError
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response

from poetic import google_identity as gid
from poetic.config import Settings, is_loopback_redirect_uri
from poetic.store import SessionStore, hash_token

logger = logging.getLogger(__name__)

# The single MCP scope this server issues. It is unrelated to Google scopes.
MCP_SCOPE = "gsc"

PENDING_TTL_SECONDS = 600  # time allowed on Google's sign-in screens
AUTH_CODE_TTL_SECONDS = 300
# Never-used registrations disappear after a week (an Owner may add the org
# connector days before anyone connects); registrations that someone signed in
# through are kept while in use (sliding) so the connector keeps working
# without being re-added. /register is also rate limited globally in app.py
# so junk registrations cannot fill the Key Value store.
UNAUTHENTICATED_CLIENT_TTL_SECONDS = 7 * 86400
AUTHENTICATED_CLIENT_TTL_SECONDS = 180 * 86400
# After a refresh token is rotated, a second request with the same old token
# within this window (e.g. two concurrent refreshes from one client) gets the
# same new token pair instead of invalid_grant.
REFRESH_GRACE_SECONDS = 30

_FORBIDDEN_SCHEMES = frozenset({"javascript", "data", "vbscript", "file", "about", "blob"})


def _normalize_resource(resource: str) -> Optional[str]:
    try:
        return str(AnyHttpUrl(resource)).removesuffix("/")
    except ValidationError:
        return None


class PoeticAuthorizationCode(AuthorizationCode):
    google_refresh_token: Optional[str] = None


class PoeticRefreshToken(RefreshToken):
    resource: Optional[str] = None
    google_refresh_token: Optional[str] = None
    # True when the token was rotated moments ago (inside the grace window).
    in_grace: bool = False


class KVGoogleOAuthProvider:
    """Implements the MCP SDK's OAuthAuthorizationServerProvider protocol."""

    def __init__(
        self,
        settings: Settings,
        store: SessionStore,
        http_factory: gid.HttpClientFactory = gid.default_http_client,
    ) -> None:
        self.settings = settings
        self.store = store
        self.http_factory = http_factory
        self._resource = _normalize_resource(settings.resource_url)

    # ------------------------------------------------------------------ keys
    @staticmethod
    def _client_key(client_id: str) -> str:
        return SessionStore.key("client", client_id)

    # ------------------------------------------------------- redirect policy
    def is_allowed_redirect_uri(self, redirect_uri: str) -> bool:
        if not redirect_uri:
            return False
        parsed = urlparse(redirect_uri)
        if (
            parsed.scheme.lower() in _FORBIDDEN_SCHEMES
            or parsed.fragment
            or parsed.username is not None
            or parsed.password is not None
        ):
            return False
        if is_loopback_redirect_uri(redirect_uri):
            return True
        try:
            normalized = str(AnyUrl(redirect_uri))
        except ValidationError:
            return False
        return normalized in self.settings.allowed_redirect_uris

    # --------------------------------------------------------------- clients
    async def get_client(self, client_id: str) -> Optional[OAuthClientInformationFull]:
        key = self._client_key(client_id)
        record = await self.store.get(key)
        if record is None:
            return None
        if record.get("authenticated"):
            await self.store.expire(key, AUTHENTICATED_CLIENT_TTL_SECONDS)
        return OAuthClientInformationFull.model_validate(record["info"])

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        redirect_uris = [str(u) for u in (client_info.redirect_uris or [])]
        if not redirect_uris:
            raise RegistrationError(
                error="invalid_redirect_uri",
                error_description="At least one redirect_uri is required.",
            )
        rejected = [u for u in redirect_uris if not self.is_allowed_redirect_uri(u)]
        if rejected:
            raise RegistrationError(
                error="invalid_redirect_uri",
                error_description=(
                    "redirect_uri is not allowed by this server: "
                    + ", ".join(rejected)
                    + ". Add it to POETIC_ALLOWED_REDIRECT_URIS to allow it."
                ),
            )
        if not client_info.client_id:
            return
        await self.store.put(
            self._client_key(client_info.client_id),
            {"info": client_info.model_dump(mode="json"), "authenticated": False},
            UNAUTHENTICATED_CLIENT_TTL_SECONDS,
        )

    async def _mark_client_authenticated(self, client_id: str) -> None:
        key = self._client_key(client_id)
        record = await self.store.get(key)
        if record is None:
            return
        record["authenticated"] = True
        await self.store.put(key, record, AUTHENTICATED_CLIENT_TTL_SECONDS)

    # ------------------------------------------------------------- authorize
    async def authorize(
        self, client: OAuthClientInformationFull, params: AuthorizationParams
    ) -> str:
        if not self.is_allowed_redirect_uri(str(params.redirect_uri)):
            raise AuthorizeError(
                error="invalid_request",
                error_description="redirect_uri is not allowed by this server.",
            )
        if params.resource and _normalize_resource(params.resource) != self._resource:
            raise AuthorizeError(
                error="invalid_request",
                error_description=f"Resource '{params.resource}' is not served here.",
            )
        state = secrets.token_urlsafe(32)
        await self.store.put(
            SessionStore.token_key("pending", state),
            {
                "client_id": client.client_id,
                "params": params.model_dump(mode="json"),
            },
            PENDING_TTL_SECONDS,
        )
        return gid.build_authorize_url(
            self.settings.google_client_id,
            self.settings.callback_url,
            state,
            self.settings.allowed_email_domains,
        )

    async def handle_oauth_callback(self, request: Request) -> Response:
        """Handles Google's redirect back to /oauth/callback."""
        state = request.query_params.get("state") or ""
        pending = (
            await self.store.take(SessionStore.token_key("pending", state))
            if state
            else None
        )
        if pending is None:
            return JSONResponse(
                {
                    "error": "invalid_request",
                    "error_description": "Sign-in link expired or already used. Start again from Claude.",
                },
                status_code=400,
            )
        params = AuthorizationParams.model_validate(pending["params"])
        redirect_uri = str(params.redirect_uri)
        if not self.is_allowed_redirect_uri(redirect_uri):
            return JSONResponse(
                {"error": "invalid_request", "error_description": "redirect_uri is not allowed."},
                status_code=400,
            )

        def back_to_client(**kwargs: Optional[str]) -> RedirectResponse:
            return RedirectResponse(
                construct_redirect_uri(redirect_uri, state=params.state, **kwargs),
                status_code=302,
            )

        if request.query_params.get("error"):
            return back_to_client(
                error=request.query_params.get("error"),
                error_description=request.query_params.get("error_description"),
            )
        google_code = request.query_params.get("code")
        if not google_code:
            return back_to_client(
                error="invalid_request",
                error_description="Google did not return an authorization code.",
            )

        try:
            token_data = await gid.exchange_code(
                self.http_factory,
                self.settings.google_client_id,
                self.settings.google_client_secret,
                self.settings.callback_url,
                google_code,
            )
        except (gid.GoogleIdentityError, gid.GoogleUnavailableError) as exc:
            logger.warning("Google code exchange failed: %s", exc)
            return back_to_client(
                error="server_error",
                error_description="Google sign-in could not be completed. Try connecting again.",
            )

        try:
            login = gid.identity_from_token_response(
                token_data,
                self.settings.google_client_id,
                self.settings.allowed_email_domains,
            )
        except gid.GoogleIdentityError as exc:
            logger.warning("Sign-in denied for %s: %s", exc.email or "unknown account", exc)
            if token_data.get("refresh_token"):
                await gid.revoke(self.http_factory, token_data["refresh_token"])
            return back_to_client(error="access_denied", error_description=str(exc))

        if not login.refresh_token:
            # Without it, token refreshes could never re-check the account
            # with Google, so offboarding would not work. Fail closed.
            logger.warning("Google returned no refresh token for %s; sign-in refused", login.email)
            return back_to_client(
                error="server_error",
                error_description="Google did not return a refresh token. Try connecting again.",
            )

        code = secrets.token_urlsafe(32)
        await self.store.put(
            SessionStore.token_key("code", code),
            {
                "client_id": pending["client_id"],
                "scopes": params.scopes or [MCP_SCOPE],
                "expires_at": time.time() + AUTH_CODE_TTL_SECONDS,
                "code_challenge": params.code_challenge,
                "redirect_uri": redirect_uri,
                "redirect_uri_provided_explicitly": params.redirect_uri_provided_explicitly,
                "resource": params.resource or self.settings.resource_url,
                "subject": login.email,
                "google_refresh_token": login.refresh_token,
            },
            AUTH_CODE_TTL_SECONDS,
        )
        await self._mark_client_authenticated(pending["client_id"])
        logger.info("Sign-in approved for %s", login.email)
        return back_to_client(code=code)

    # ----------------------------------------------------- authorization code
    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> Optional[PoeticAuthorizationCode]:
        record = await self.store.get(SessionStore.token_key("code", authorization_code))
        if record is None or record.get("client_id") != client.client_id:
            return None
        return PoeticAuthorizationCode(code=authorization_code, **record)

    async def exchange_authorization_code(
        self,
        client: OAuthClientInformationFull,
        authorization_code: PoeticAuthorizationCode,
    ) -> OAuthToken:
        # Single use: atomically remove the code; a replay finds nothing.
        record = await self.store.take(
            SessionStore.token_key("code", authorization_code.code)
        )
        if record is None or record.get("client_id") != client.client_id:
            raise TokenError(error="invalid_grant", error_description="Authorization code already used.")
        return await self._issue_tokens(
            client_id=client.client_id,
            scopes=record["scopes"],
            resource=record.get("resource"),
            subject=record.get("subject"),
            google_refresh_token=record.get("google_refresh_token"),
        )

    async def _issue_tokens(
        self,
        client_id: str,
        scopes: list[str],
        resource: Optional[str],
        subject: Optional[str],
        google_refresh_token: Optional[str],
    ) -> OAuthToken:
        now = int(time.time())
        access_ttl = self.settings.access_token_ttl_seconds
        refresh_ttl = self.settings.refresh_token_ttl_seconds
        access_token = secrets.token_urlsafe(32)
        refresh_token = secrets.token_urlsafe(32)
        access_key = SessionStore.token_key("access", access_token)
        refresh_key = SessionStore.token_key("refresh", refresh_token)

        await self.store.put(
            access_key,
            {
                "client_id": client_id,
                "scopes": scopes,
                "expires_at": now + access_ttl,
                "resource": resource,
                "subject": subject,
                "refresh_hash": hash_token(refresh_token),
            },
            access_ttl,
        )
        await self.store.put(
            refresh_key,
            {
                "client_id": client_id,
                "scopes": scopes,
                "expires_at": now + refresh_ttl,
                "resource": resource,
                "subject": subject,
                "google_refresh_token": google_refresh_token,
                "access_hash": hash_token(access_token),
            },
            refresh_ttl,
        )
        return OAuthToken(
            access_token=access_token,
            token_type="Bearer",
            expires_in=access_ttl,
            scope=" ".join(scopes),
            refresh_token=refresh_token,
        )

    # --------------------------------------------------------- refresh token
    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> Optional[PoeticRefreshToken]:
        record = await self.store.get(SessionStore.token_key("refresh", refresh_token))
        if record is None:
            grace = await self.store.get(SessionStore.token_key("refresh_grace", refresh_token))
            if grace is None or grace.get("client_id") != client.client_id:
                return None
            return PoeticRefreshToken(
                token=refresh_token,
                client_id=grace["client_id"],
                scopes=grace["scopes"],
                expires_at=int(time.time()) + REFRESH_GRACE_SECONDS,
                in_grace=True,
            )
        if record.get("client_id") != client.client_id:
            return None
        return PoeticRefreshToken(
            token=refresh_token,
            client_id=record["client_id"],
            scopes=record["scopes"],
            expires_at=record.get("expires_at"),
            subject=record.get("subject"),
            resource=record.get("resource"),
            google_refresh_token=record.get("google_refresh_token"),
        )

    async def exchange_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: PoeticRefreshToken,
        scopes: list[str],
    ) -> OAuthToken:
        if scopes and not set(scopes).issubset(refresh_token.scopes):
            raise TokenError(
                error="invalid_scope",
                error_description="Requested scopes exceed those originally granted.",
            )
        refresh_key = SessionStore.token_key("refresh", refresh_token.token)
        if refresh_token.in_grace:
            return await self._token_from_grace(client, refresh_token.token)

        google_refresh = refresh_token.google_refresh_token
        if not google_refresh:
            # Sessions are only issued with a Google refresh token (see
            # handle_oauth_callback); one without it cannot be re-checked.
            await self._end_session(refresh_key)
            raise TokenError(
                error="invalid_grant",
                error_description="Your sign-in can no longer be verified. Reconnect to continue.",
            )
        try:
            still_valid, rotated = await gid.refresh_is_valid(
                self.http_factory,
                self.settings.google_client_id,
                self.settings.google_client_secret,
                google_refresh,
            )
        except gid.GoogleUnavailableError as exc:
            # Keep the session; the client can retry once Google answers.
            logger.warning("Google unavailable during refresh: %s", exc)
            raise TokenError(
                error="invalid_request",
                error_description="Could not confirm your Google sign-in right now. Try again shortly.",
            ) from exc
        if not still_valid:
            await self._end_session(refresh_key)
            logger.info("Google no longer accepts the sign-in for %s", refresh_token.subject)
            raise TokenError(
                error="invalid_grant",
                error_description="Your Google sign-in is no longer valid. Reconnect to continue.",
            )
        google_refresh = rotated or google_refresh

        # Rotate so the old refresh token works once:
        # 1. store the new pair;
        # 2. claim the rotation by writing the grace record only if none
        #    exists (SET NX). Of several concurrent refreshes exactly one
        #    wins; the others discard their pair and return the winner's;
        # 3. consume the old refresh token.
        # The claim is written before the old token is removed, so a request
        # arriving at any moment finds one or the other, never neither.
        new_scopes = scopes or refresh_token.scopes
        token = await self._issue_tokens(
            client_id=client.client_id,
            scopes=new_scopes,
            resource=refresh_token.resource,
            subject=refresh_token.subject,
            google_refresh_token=google_refresh,
        )
        grace_key = SessionStore.token_key("refresh_grace", refresh_token.token)
        claimed = await self.store.add(
            grace_key,
            {
                "client_id": client.client_id,
                "scopes": new_scopes,
                "token": token.model_dump(mode="json"),
                "refresh_hash": hash_token(token.refresh_token or ""),
            },
            REFRESH_GRACE_SECONDS,
        )
        if not claimed:
            await self._discard_tokens(token)
            return await self._token_from_grace(client, refresh_token.token)
        record = await self.store.take(refresh_key)
        if record is None:
            # Revoked or ended between loading it and now.
            await self.store.delete(grace_key)
            await self._discard_tokens(token)
            raise TokenError(error="invalid_grant", error_description="Refresh token is no longer valid.")
        if record.get("access_hash"):
            await self.store.delete(SessionStore.key("access", record["access_hash"]))
        return token

    async def _token_from_grace(
        self, client: OAuthClientInformationFull, old_refresh_token: str
    ) -> OAuthToken:
        """Returns the pair a just-finished rotation issued for this token,
        provided that session is still alive (not revoked or ended because
        Google stopped accepting the account)."""
        grace = await self.store.get(SessionStore.token_key("refresh_grace", old_refresh_token))
        if (
            grace is not None
            and grace.get("client_id") == client.client_id
            and await self.store.exists(SessionStore.key("refresh", grace.get("refresh_hash", "")))
        ):
            return OAuthToken.model_validate(grace["token"])
        raise TokenError(error="invalid_grant", error_description="Refresh token already used.")

    async def _discard_tokens(self, token: OAuthToken) -> None:
        await self.store.delete(
            SessionStore.token_key("access", token.access_token),
            SessionStore.token_key("refresh", token.refresh_token or ""),
        )

    async def _end_session(self, refresh_key: str) -> None:
        record = await self.store.take(refresh_key)
        if record and record.get("access_hash"):
            await self.store.delete(SessionStore.key("access", record["access_hash"]))

    # ---------------------------------------------------------- access token
    async def load_access_token(self, token: str) -> Optional[AccessToken]:
        if not token:
            return None
        record = await self.store.get(SessionStore.token_key("access", token))
        if record is None:
            return None
        if record.get("expires_at") and record["expires_at"] < int(time.time()):
            return None
        resource = record.get("resource")
        if resource and _normalize_resource(resource) != self._resource:
            return None
        return AccessToken(
            token=token,
            client_id=record["client_id"],
            scopes=record["scopes"],
            expires_at=record.get("expires_at"),
            resource=resource,
            subject=record.get("subject"),
        )

    # ---------------------------------------------------------------- revoke
    async def revoke_token(self, token: AccessToken | PoeticRefreshToken) -> None:
        """Ends this MCP session only.

        The user's Google grant is deliberately left alone: revoking a Google
        refresh token removes the whole grant for that user and OAuth client,
        which would also end their other sessions (e.g. claude.ai when they
        disconnect Claude Code).
        """
        if isinstance(token, RefreshToken):
            # End the token's own session first, then the session it was
            # rotated into moments ago, if any. In this order a concurrent
            # refresh either finds the token gone and aborts, or has already
            # written its grace claim (claims precede the take), which the
            # second step then finds and ends.
            await self._end_session(SessionStore.token_key("refresh", token.token))
            grace = await self.store.take(SessionStore.token_key("refresh_grace", token.token))
            if grace and grace.get("refresh_hash"):
                await self._end_session(SessionStore.key("refresh", grace["refresh_hash"]))
        else:
            access = await self.store.take(SessionStore.token_key("access", token.token))
            if access and access.get("refresh_hash"):
                await self._end_session(SessionStore.key("refresh", access["refresh_hash"]))
