import asyncio
import json
import logging
from typing import Any

import redis.asyncio as redis

from app.core.config import settings

logger = logging.getLogger(__name__)


class Cache:
    """redis cache with a process-local fallback and per-key refresh locks."""

    def __init__(self) -> None:
        self.redis: redis.Redis[Any] | None = None
        self.local: dict[str, Any] = {}
        self.locks: dict[str, asyncio.Lock] = {}

    async def connect(self) -> None:
        if not settings.REDIS_URL:
            return
        candidate = redis.from_url(settings.REDIS_URL, decode_responses=True)
        try:
            await candidate.ping()
        except Exception as exc:
            # warn that we fallback to memory
            logger.warning("redis unavailable; using local cache: %s", exc)
            await candidate.close()
            return
        self.redis = candidate

    async def close(self) -> None:
        if self.redis:
            await self.redis.close()

    async def get(self, key: str) -> Any | None:
        if self.redis:
            try:
                value = await self.redis.get(key)
                return json.loads(value) if value else None
            except Exception as exc:
                logger.warning("redis read failed: %s", exc)
        return self.local.get(key)

    async def set(self, key: str, value: Any, ttl: int) -> None:
        self.local[key] = value
        if self.redis:
            try:
                await self.redis.set(key, json.dumps(value), ex=ttl)
            except Exception as exc:
                logger.warning("redis write failed: %s", exc)

    def lock(self, key: str) -> asyncio.Lock:
        return self.locks.setdefault(key, asyncio.Lock())

    async def ping(self) -> bool:
        if not self.redis:
            return False
        try:
            return bool(await self.redis.ping())
        except Exception:
            return False


cache = Cache()
