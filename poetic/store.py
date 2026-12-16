"""Encrypted session storage in Render Key Value (Redis-compatible).

* Records are JSON encrypted with Fernet, so a dump of the Key Value instance
  does not reveal Google refresh tokens or session metadata.
* Bearer tokens are never stored as keys: keys hold a SHA-256 hash of the
  token. The one place raw tokens are kept is the refresh grace record
  (encrypted, 30 seconds), which lets a client that refreshes twice at once
  get the same new token pair back.
* Every key has a TTL, so abandoned sessions and registrations clean
  themselves up.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
from typing import Any, Optional

from cryptography.fernet import Fernet, InvalidToken

logger = logging.getLogger(__name__)

KEY_PREFIX = "gscmcp:"


def _derive_fernet_key(secret: str) -> bytes:
    """Derives a Fernet key from an arbitrary secret string.

    Render's ``generateValue`` produces a base64 string that is not
    necessarily a valid Fernet key, so the key is derived instead.
    """
    digest = hashlib.sha256(b"poetic-gsc-mcp/v1:" + secret.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class SessionStore:
    """Thin async wrapper over a ``redis.asyncio.Redis`` client."""

    def __init__(self, redis: Any, encryption_secret: str) -> None:
        self._redis = redis
        self._fernet = Fernet(_derive_fernet_key(encryption_secret))

    @staticmethod
    def key(kind: str, ident: str) -> str:
        return f"{KEY_PREFIX}{kind}:{ident}"

    @classmethod
    def token_key(cls, kind: str, token: str) -> str:
        return cls.key(kind, hash_token(token))

    def _encode(self, value: dict) -> bytes:
        return self._fernet.encrypt(
            json.dumps(value, separators=(",", ":")).encode("utf-8")
        )

    def _decode(self, key: str, raw: Optional[bytes]) -> Optional[dict]:
        if raw is None:
            return None
        try:
            return json.loads(self._fernet.decrypt(raw))
        except (InvalidToken, ValueError):
            # Wrong key (e.g. POETIC_TOKEN_ENCRYPTION_KEY rotated) or corrupt
            # data: treat as absent so the user simply signs in again.
            logger.warning("Discarding unreadable session record %s", key)
            return None

    async def put(self, key: str, value: dict, ttl_seconds: int) -> None:
        await self._redis.set(key, self._encode(value), ex=max(1, int(ttl_seconds)))

    async def add(self, key: str, value: dict, ttl_seconds: int) -> bool:
        """Stores a record only if the key is absent. True if it was stored."""
        stored = await self._redis.set(
            key, self._encode(value), ex=max(1, int(ttl_seconds)), nx=True
        )
        return bool(stored)

    async def exists(self, key: str) -> bool:
        return bool(await self._redis.exists(key))

    async def get(self, key: str) -> Optional[dict]:
        return self._decode(key, await self._redis.get(key))

    async def take(self, key: str) -> Optional[dict]:
        """Atomically reads and deletes a record (single-use codes/tokens)."""
        return self._decode(key, await self._redis.getdel(key))

    async def delete(self, *keys: str) -> int:
        keys = tuple(k for k in keys if k)
        if not keys:
            return 0
        return int(await self._redis.delete(*keys))

    async def expire(self, key: str, ttl_seconds: int) -> None:
        await self._redis.expire(key, max(1, int(ttl_seconds)))

    async def ping(self) -> bool:
        return bool(await self._redis.ping())

    async def close(self) -> None:
        close = getattr(self._redis, "aclose", None) or getattr(self._redis, "close", None)
        if close is not None:
            await close()
