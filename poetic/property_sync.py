"""Keeps the service account's Search Console property list up to date.

New service accounts can't be added in the Search Console UI (Google's
"email not found" bug, since April 2026). The workaround makes the service
account a verified owner through the Site Verification API. Search Console
then still needs the property added to the service account's own account
(``sites.add``), which only the service account itself can do.

This module does that second step on a timer: it lists the sites the service
account is a verified owner of and adds any that are missing from its Search
Console list. It never removes anything and never changes owners, so people
who add properties (with the gsc-add-property skill) never need the key.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Optional, Protocol

logger = logging.getLogger("poetic.property_sync")

SYNC_SCOPES = (
    "https://www.googleapis.com/auth/webmasters",
    "https://www.googleapis.com/auth/siteverification",
)
UNVERIFIED = "siteUnverifiedUser"
DEFAULT_INTERVAL_MINUTES = 5
_FIRST_RUN_DELAY_SECONDS = 15


class SearchConsoleClient(Protocol):
    def verified_resources(self) -> list[dict]: ...
    def property_levels(self) -> dict[str, str]: ...
    def add_property(self, site_url: str) -> None: ...


def site_url_for(resource: Mapping[str, Any]) -> Optional[str]:
    """Search Console siteUrl for a Site Verification web resource."""
    site = resource.get("site") or {}
    identifier = (site.get("identifier") or "").strip()
    kind = site.get("type")
    if not identifier:
        return None
    if kind == "SITE":
        return identifier
    if kind == "INET_DOMAIN":
        return f"sc-domain:{identifier}"
    return None


def sync_once(client: SearchConsoleClient) -> list[str]:
    """Adds missing verified properties. Returns the siteUrls it added."""
    wanted: list[str] = []
    for resource in client.verified_resources():
        url = site_url_for(resource)
        if url and url not in wanted:
            wanted.append(url)
    levels = client.property_levels()
    added = []
    for url in wanted:
        if url in levels and levels[url] != UNVERIFIED:
            continue
        try:
            client.add_property(url)
        except Exception as exc:  # keep going with the other properties
            logger.warning("Could not add Search Console property %s: %s", url, exc)
            continue
        logger.info("Added Search Console property %s", url)
        added.append(url)
    return added


class GoogleSearchConsoleClient:
    """SearchConsoleClient backed by google-api-python-client."""

    def __init__(self, credentials: Any) -> None:
        from googleapiclient.discovery import build

        self._verification = build(
            "siteVerification", "v1", credentials=credentials, cache_discovery=False
        )
        self._console = build(
            "searchconsole", "v1", credentials=credentials, cache_discovery=False
        )

    def verified_resources(self) -> list[dict]:
        return self._verification.webResource().list().execute().get("items", [])

    def property_levels(self) -> dict[str, str]:
        entries = self._console.sites().list().execute().get("siteEntry", [])
        return {e["siteUrl"]: e.get("permissionLevel", "") for e in entries}

    def add_property(self, site_url: str) -> None:
        self._console.sites().add(siteUrl=site_url).execute()


def load_service_account_credentials(env: Optional[Mapping[str, str]] = None) -> Any:
    """Service-account credentials from GSC_CREDENTIALS or GSC_CREDENTIALS_PATH.

    Returns None when neither is set or they aren't a service-account key.
    """
    from google.oauth2 import service_account

    env = os.environ if env is None else env
    raw = (env.get("GSC_CREDENTIALS") or "").strip()
    path = os.path.expanduser(os.path.expandvars((env.get("GSC_CREDENTIALS_PATH") or "").strip()))
    try:
        if raw:
            info = json.loads(raw)
        elif path and os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                info = json.load(fh)
        else:
            return None
        if info.get("type") != "service_account":
            return None
        return service_account.Credentials.from_service_account_info(
            info, scopes=list(SYNC_SCOPES)
        )
    except (ValueError, OSError) as exc:
        logger.warning("Property sync disabled: unreadable service-account key (%s)", type(exc).__name__)
        return None


@dataclass
class PropertySync:
    """Runs sync_once every ``interval_seconds`` in the background."""

    client_factory: Callable[[], SearchConsoleClient]
    interval_seconds: float
    first_run_delay_seconds: float = _FIRST_RUN_DELAY_SECONDS

    async def run_forever(self) -> None:
        await asyncio.sleep(self.first_run_delay_seconds)
        client: Optional[SearchConsoleClient] = None
        while True:
            try:
                if client is None:
                    client = await asyncio.to_thread(self.client_factory)
                await asyncio.to_thread(sync_once, client)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                # Usually a disabled API or a transient Google error. Logged
                # without the traceback's request details; retried next round.
                logger.warning("Search Console property sync failed: %s", exc)
                client = None
            await asyncio.sleep(self.interval_seconds)


def interval_minutes_from_env(env: Optional[Mapping[str, str]] = None) -> int:
    """POETIC_PROPERTY_SYNC_MINUTES: default 5, 0 turns the sync off."""
    env = os.environ if env is None else env
    raw = (env.get("POETIC_PROPERTY_SYNC_MINUTES") or "").strip()
    if not raw:
        return DEFAULT_INTERVAL_MINUTES
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"POETIC_PROPERTY_SYNC_MINUTES must be an integer, got {raw!r}") from exc
    if value < 0:
        raise ValueError(f"POETIC_PROPERTY_SYNC_MINUTES must be 0 or more, got {value}")
    return value


def from_env(env: Optional[Mapping[str, str]] = None) -> Optional[PropertySync]:
    """The configured PropertySync, or None if disabled or no key is set."""
    minutes = interval_minutes_from_env(env)
    if minutes == 0:
        logger.info("Search Console property sync is off (POETIC_PROPERTY_SYNC_MINUTES=0)")
        return None
    credentials = load_service_account_credentials(env)
    if credentials is None:
        logger.info("Search Console property sync is off: no service-account key")
        return None
    return PropertySync(
        client_factory=lambda: GoogleSearchConsoleClient(credentials),
        interval_seconds=minutes * 60,
    )
