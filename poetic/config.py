"""Environment configuration for the Poetic GSC MCP wrapper.

Every required setting fails closed: the server refuses to start rather than
run with sign-in disabled or with an empty domain allowlist.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import FrozenSet, Iterable, Mapping, Optional
from urllib.parse import urlparse

from pydantic import AnyUrl, ValidationError

MCP_PATH = "/mcp"
OAUTH_CALLBACK_PATH = "/oauth/callback"

# Loopback hosts accepted as redirect URIs for native clients (RFC 8252 §7.3),
# e.g. Claude Code and other CLIs.
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_FORBIDDEN_SCHEMES = frozenset(
    {"javascript", "data", "vbscript", "file", "about", "blob"}
)
_MIN_ENCRYPTION_SECRET_LENGTH = 32


class ConfigError(ValueError):
    """Raised when required configuration is missing or invalid."""


def is_loopback_redirect_uri(uri: str) -> bool:
    parsed = urlparse(uri)
    return (
        parsed.scheme == "http"
        and parsed.hostname in _LOOPBACK_HOSTS
        and parsed.username is None
        and parsed.password is None
        and not parsed.fragment
    )


def normalize_redirect_uris(raw: Iterable[str]) -> FrozenSet[str]:
    """Validates the operator-configured redirect URI allowlist.

    Entries are normalized through ``pydantic.AnyUrl`` so they compare equal to
    the redirect URIs the MCP SDK validates on client registration.
    """
    normalized = set()
    for entry in raw:
        candidate = entry.strip()
        if not candidate:
            continue
        try:
            uri = str(AnyUrl(candidate))
        except ValidationError as exc:
            raise ConfigError(f"Invalid redirect URI: {candidate!r}") from exc
        parsed = urlparse(uri)
        if parsed.scheme.lower() in _FORBIDDEN_SCHEMES:
            raise ConfigError(f"Forbidden redirect URI scheme: {candidate!r}")
        if parsed.fragment or parsed.username or parsed.password:
            raise ConfigError(
                f"Redirect URI must not contain a fragment or userinfo: {candidate!r}"
            )
        if parsed.scheme == "http" and not is_loopback_redirect_uri(uri):
            raise ConfigError(
                f"Redirect URI must use https unless it is loopback: {candidate!r}"
            )
        normalized.add(uri)
    return frozenset(normalized)


def _normalize_issuer(raw: str) -> str:
    issuer = raw.strip().rstrip("/")
    parsed = urlparse(issuer)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ConfigError(f"Issuer URL must be an absolute URL: {raw!r}")
    if parsed.path or parsed.query or parsed.fragment:
        raise ConfigError(
            f"Issuer URL must be the bare origin (no path such as /mcp): {raw!r}"
        )
    if parsed.scheme == "http" and parsed.hostname not in _LOOPBACK_HOSTS:
        raise ConfigError(f"Issuer URL must use https: {raw!r}")
    return issuer


_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def _parse_domains(raw: str) -> FrozenSet[str]:
    domains = set()
    for entry in raw.split(","):
        domain = entry.strip().lower().lstrip("@").strip()
        if not domain:
            if entry.strip():
                raise ConfigError(f"POETIC_ALLOWED_EMAIL_DOMAINS has an empty entry: {entry!r}")
            continue
        if not _DOMAIN_RE.match(domain):
            raise ConfigError(f"POETIC_ALLOWED_EMAIL_DOMAINS has an invalid domain: {entry!r}")
        domains.add(domain)
    return frozenset(domains)


def _positive_int(env: Mapping[str, str], key: str, default: int) -> int:
    raw = (env.get(key) or "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigError(f"{key} must be an integer, got {raw!r}") from exc
    if value <= 0:
        raise ConfigError(f"{key} must be positive, got {value}")
    return value


@dataclass(frozen=True)
class Settings:
    google_client_id: str
    google_client_secret: str
    issuer_url: str
    allowed_email_domains: FrozenSet[str]
    allowed_redirect_uris: FrozenSet[str]
    kv_url: str
    encryption_secret: str
    host: str = "0.0.0.0"
    port: int = 10000
    access_token_ttl_seconds: int = 3600
    refresh_token_ttl_seconds: int = 30 * 86400

    @property
    def resource_url(self) -> str:
        return f"{self.issuer_url}{MCP_PATH}"

    @property
    def callback_url(self) -> str:
        return f"{self.issuer_url}{OAUTH_CALLBACK_PATH}"

    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None) -> "Settings":
        env = os.environ if env is None else env

        def get(key: str) -> str:
            return (env.get(key) or "").strip()

        missing = [
            key
            for key in (
                "GOOGLE_OAUTH_CLIENT_ID",
                "GOOGLE_OAUTH_CLIENT_SECRET",
                "POETIC_ALLOWED_EMAIL_DOMAINS",
                "POETIC_KV_URL",
                "POETIC_TOKEN_ENCRYPTION_KEY",
            )
            if not get(key)
        ]
        raw_issuer = get("POETIC_ISSUER_URL") or get("RENDER_EXTERNAL_URL")
        if not raw_issuer:
            missing.append("POETIC_ISSUER_URL (or Render's RENDER_EXTERNAL_URL)")
        if missing:
            raise ConfigError(
                "Missing required environment variables: " + ", ".join(missing)
            )

        domains = _parse_domains(get("POETIC_ALLOWED_EMAIL_DOMAINS"))
        if not domains:
            raise ConfigError("POETIC_ALLOWED_EMAIL_DOMAINS has no domains")

        secret = get("POETIC_TOKEN_ENCRYPTION_KEY")
        if len(secret) < _MIN_ENCRYPTION_SECRET_LENGTH:
            raise ConfigError(
                "POETIC_TOKEN_ENCRYPTION_KEY must be at least "
                f"{_MIN_ENCRYPTION_SECRET_LENGTH} characters"
            )

        return cls(
            google_client_id=get("GOOGLE_OAUTH_CLIENT_ID"),
            google_client_secret=get("GOOGLE_OAUTH_CLIENT_SECRET"),
            issuer_url=_normalize_issuer(raw_issuer),
            allowed_email_domains=domains,
            allowed_redirect_uris=normalize_redirect_uris(
                get("POETIC_ALLOWED_REDIRECT_URIS").split(",")
            ),
            kv_url=get("POETIC_KV_URL"),
            encryption_secret=secret,
            host=get("POETIC_HOST") or "0.0.0.0",
            port=_positive_int(env, "PORT", 10000),
            refresh_token_ttl_seconds=_positive_int(
                env, "POETIC_REFRESH_TOKEN_TTL_DAYS", 30
            )
            * 86400,
        )
