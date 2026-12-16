"""Google sign-in used only to prove who the user is.

Search Console data is read with the shared service account; the user's
Google account is used for two things only:

1. At sign-in, to check the account is a verified address on an allowed
   Google Workspace domain (e.g. poetic.io).
2. On every MCP token refresh, to confirm Google still accepts the account's
   refresh token. Disabling someone in Google Workspace therefore cuts off
   their access within one access-token lifetime (1 hour).
"""

from __future__ import annotations

import base64
import json
import logging
import time
from dataclasses import dataclass
from typing import Callable, FrozenSet, Optional
from urllib.parse import urlencode

import httpx

GOOGLE_AUTHORIZE_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_REVOKE_URL = "https://oauth2.googleapis.com/revoke"
GOOGLE_SCOPES = ("openid", "email")
logger = logging.getLogger(__name__)
_GOOGLE_ISSUERS = frozenset({"https://accounts.google.com", "accounts.google.com"})
_CLOCK_SKEW_SECONDS = 60


class GoogleIdentityError(Exception):
    """The Google account is not allowed, or the ID token is unusable."""

    def __init__(self, message: str, email: Optional[str] = None) -> None:
        super().__init__(message)
        # The address that was refused, when known, for the audit log.
        self.email = email


class GoogleUnavailableError(Exception):
    """Google could not be reached or answered with a server error."""


@dataclass(frozen=True)
class GoogleLogin:
    email: str
    subject: str
    hosted_domain: str
    refresh_token: Optional[str]


HttpClientFactory = Callable[[], httpx.AsyncClient]


def default_http_client() -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=15.0)


def build_authorize_url(
    client_id: str,
    callback_url: str,
    state: str,
    allowed_domains: FrozenSet[str],
) -> str:
    params = {
        "client_id": client_id,
        "redirect_uri": callback_url,
        "response_type": "code",
        "scope": " ".join(GOOGLE_SCOPES),
        # offline + consent so Google returns a refresh token every time; it is
        # what lets token refreshes notice a disabled Workspace account.
        "access_type": "offline",
        "prompt": "consent select_account",
        "state": state,
    }
    if len(allowed_domains) == 1:
        # Only a UI hint for Google's account chooser; the real check is
        # identity_from_id_token below.
        params["hd"] = next(iter(allowed_domains))
    return f"{GOOGLE_AUTHORIZE_URL}?{urlencode(params)}"


def _decode_jwt_payload(token: str) -> dict:
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        return json.loads(base64.urlsafe_b64decode(payload))
    except (IndexError, ValueError) as exc:
        raise GoogleIdentityError("Google returned a malformed ID token.") from exc


def identity_from_token_response(
    token_data: dict,
    client_id: str,
    allowed_domains: FrozenSet[str],
    now: Optional[float] = None,
) -> GoogleLogin:
    """Validates the ID token from Google's token endpoint and the domain.

    The ID token is read without checking its signature. That is allowed
    because it was received directly from Google's token endpoint over TLS in
    exchange for our client secret (OpenID Connect Core 1.0, section 3.1.3.7).
    Never call this with an ID token that came from anywhere else.
    """
    id_token = token_data.get("id_token")
    if not isinstance(id_token, str) or not id_token:
        raise GoogleIdentityError("Google did not return an ID token.")
    claims = _decode_jwt_payload(id_token)
    now = time.time() if now is None else now

    if claims.get("iss") not in _GOOGLE_ISSUERS:
        raise GoogleIdentityError("ID token was not issued by Google.")
    aud = claims.get("aud")
    audiences = aud if isinstance(aud, list) else [aud]
    if client_id not in audiences:
        raise GoogleIdentityError("ID token was issued to a different client.")
    try:
        if float(claims.get("exp", 0)) + _CLOCK_SKEW_SECONDS < now:
            raise GoogleIdentityError("ID token has expired.")
    except (TypeError, ValueError) as exc:
        raise GoogleIdentityError("ID token has no valid expiry.") from exc

    email = str(claims.get("email") or "").strip().lower()
    if not email or claims.get("email_verified") not in (True, "true"):
        raise GoogleIdentityError(
            "Google account has no verified email address.", email=email or None
        )
    email_domain = email.rpartition("@")[2]
    hosted_domain = str(claims.get("hd") or "").strip().lower()
    allowed = ", ".join(sorted(f"@{d}" for d in allowed_domains))
    # Both must match: `hd` proves it is a Workspace account managed by that
    # domain, the email suffix guards against Workspaces with extra domains.
    if (
        not email_domain
        or not hosted_domain
        or email_domain not in allowed_domains
        or hosted_domain not in allowed_domains
    ):
        raise GoogleIdentityError(
            f"Only Google Workspace accounts ending in {allowed} can use this server.",
            email=email,
        )
    subject = str(claims.get("sub") or "")
    if not subject:
        raise GoogleIdentityError("ID token has no subject.")
    return GoogleLogin(
        email=email,
        subject=subject,
        hosted_domain=hosted_domain,
        refresh_token=token_data.get("refresh_token"),
    )


async def _post_token_endpoint(
    http_factory: HttpClientFactory, data: dict
) -> tuple[int, dict]:
    try:
        async with http_factory() as client:
            response = await client.post(GOOGLE_TOKEN_URL, data=data)
    except httpx.HTTPError as exc:
        raise GoogleUnavailableError(f"Could not reach Google: {exc}") from exc
    if response.status_code >= 500:
        raise GoogleUnavailableError(f"Google returned HTTP {response.status_code}")
    try:
        body = response.json()
    except ValueError as exc:
        raise GoogleUnavailableError("Google returned a non-JSON response") from exc
    return response.status_code, body if isinstance(body, dict) else {}


async def exchange_code(
    http_factory: HttpClientFactory,
    client_id: str,
    client_secret: str,
    callback_url: str,
    code: str,
) -> dict:
    status, body = await _post_token_endpoint(
        http_factory,
        {
            "client_id": client_id,
            "client_secret": client_secret,
            "code": code,
            "grant_type": "authorization_code",
            "redirect_uri": callback_url,
        },
    )
    if status != 200 or "error" in body:
        raise GoogleIdentityError(
            body.get("error_description")
            or body.get("error")
            or "Google rejected the sign-in."
        )
    return body


async def refresh_is_valid(
    http_factory: HttpClientFactory,
    client_id: str,
    client_secret: str,
    refresh_token: str,
) -> tuple[bool, Optional[str]]:
    """Returns (still_valid, rotated_refresh_token_if_any).

    Only Google's ``invalid_grant`` answer (the grant was revoked, the account
    was disabled or deleted, the password changed...) counts as "no longer
    valid". Everything else, including rate limits (429) and a rejected
    client secret (``invalid_client``), raises GoogleUnavailableError so the
    session is kept and nobody is signed out by a transient or configuration
    problem.
    """
    status, body = await _post_token_endpoint(
        http_factory,
        {
            "client_id": client_id,
            "client_secret": client_secret,
            "refresh_token": refresh_token,
            "grant_type": "refresh_token",
        },
    )
    if status == 200 and "access_token" in body:
        return True, body.get("refresh_token")
    error = str(body.get("error") or "")
    if status in (400, 401) and error == "invalid_grant":
        return False, None
    if error in ("invalid_client", "unauthorized_client"):
        logger.error(
            "Google rejected this server's OAuth client (%s). Check "
            "GOOGLE_OAUTH_CLIENT_ID / GOOGLE_OAUTH_CLIENT_SECRET; nobody can "
            "refresh until it is fixed.",
            error,
        )
    raise GoogleUnavailableError(
        f"Google refresh check failed: HTTP {status} {error or 'no error code'}"
    )


async def revoke(http_factory: HttpClientFactory, token: str) -> None:
    """Best-effort revocation of a Google token."""
    try:
        async with http_factory() as client:
            await client.post(GOOGLE_REVOKE_URL, data={"token": token})
    except httpx.HTTPError:
        pass
