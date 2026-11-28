"""Redis-backed incident deduplication with automatic in-memory fallback."""

import asyncio
import hashlib
import json
import logging
import os
import re
import time
from typing import Any, Literal
from urllib.parse import urlsplit

from redis.asyncio import Redis

from app.classifier import mask_secrets
from app.schemas import (
    DeduplicationMeta,
    ErrorCategory,
    TroubleshootRequest,
    TroubleshootResponse,
)

logger = logging.getLogger(__name__)

UUID_RE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
    re.IGNORECASE,
)
NUMERIC_SEGMENT_RE = re.compile(r"/\d+(?=/|$)")
VOLATILE_NUMBERS_RE = re.compile(r"\b(0x[0-9a-f]+|\d{4,})\b", re.IGNORECASE)


def compute_incident_fingerprint(req: TroubleshootRequest, category: ErrorCategory) -> str:
    """Computes a stable SHA-256 fingerprint invariant to request IDs and dynamic paths."""
    method = "NONE"
    norm_path = ""
    status_code = 0
    if req.http_context:
        method = req.http_context.method
        status_code = req.http_context.status_code or 0
        parsed_path = urlsplit(req.http_context.url).path
        norm_path = NUMERIC_SEGMENT_RE.sub("/:id", UUID_RE.sub(":uuid", parsed_path))

    raw_sig = (req.error_log or "").strip().splitlines()[0] if req.error_log else ""
    if not raw_sig and req.http_context and req.http_context.response_body:
        raw_sig = req.http_context.response_body.strip().splitlines()[0]

    clean_sig = mask_secrets(raw_sig) or ""
    clean_sig = VOLATILE_NUMBERS_RE.sub(":num", UUID_RE.sub(":uuid", clean_sig))[:160].lower()

    canonical = json.dumps(
        [
            req.service_name.lower().strip(),
            req.environment,
            category.value,
            method,
            norm_path.lower(),
            status_code,
            clean_sig,
        ],
        separators=(",", ":"),
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
    return f"fp_{digest}"


class _InMemoryEntry:
    def __init__(self, payload: str, expires_at: float) -> None:
        self.payload = payload
        self.expires_at = expires_at
        self.count = 1


class IncidentDeduplicator:
    """Deduplicates identical API incidents via Redis with automatic in-memory fallback."""

    def __init__(
        self,
        redis_client: Any | None = None,
        redis_url: str | None = None,
        ttl_seconds: int | None = None,
    ) -> None:
        self.ttl_seconds = ttl_seconds or int(os.getenv("DEDUP_TTL_SECONDS", "300"))
        resolved_url = redis_url if redis_url is not None else os.getenv("REDIS_URL")
        self._redis: Any | None = redis_client or (
            Redis.from_url(
                resolved_url,
                decode_responses=True,
                socket_connect_timeout=2.0,
                socket_timeout=2.0,
            )
            if resolved_url
            else None
        )
        self._memory: dict[str, _InMemoryEntry] = {}
        self._locks: dict[str, asyncio.Lock] = {}

    def get_lock(self, fingerprint: str) -> asyncio.Lock:
        if len(self._locks) > 2048:
            self._locks.clear()
        if fingerprint not in self._locks:
            self._locks[fingerprint] = asyncio.Lock()
        return self._locks[fingerprint]

    async def get_cached(self, fingerprint: str) -> TroubleshootResponse | None:
        if self._redis is not None:
            try:
                resp_key = f"troubleshoot:resp:{fingerprint}"
                count_key = f"troubleshoot:count:{fingerprint}"
                cached_json = await self._redis.get(resp_key)
                if cached_json:
                    count = int(await self._redis.incr(count_key))
                    ttl = max(0, int(await self._redis.ttl(resp_key)))
                    return self._hydrate_cached(cached_json, fingerprint, count, ttl, "redis")
                return None
            except Exception as exc:
                logger.warning("Redis unavailable (%s); falling back to in-memory cache.", exc)

        now = time.monotonic()
        entry = self._memory.get(fingerprint)
        if entry and entry.expires_at > now:
            entry.count += 1
            ttl = max(0, int(entry.expires_at - now))
            return self._hydrate_cached(entry.payload, fingerprint, entry.count, ttl, "memory")
        if entry:
            self._memory.pop(fingerprint, None)
        return None

    async def store(
        self,
        fingerprint: str,
        response: TroubleshootResponse,
        bypassed: bool = False,
    ) -> TroubleshootResponse:
        backend: Literal["redis", "memory", "bypassed"] = "memory"
        if self._redis is not None:
            try:
                resp_key = f"troubleshoot:resp:{fingerprint}"
                count_key = f"troubleshoot:count:{fingerprint}"
                serialized = response.model_dump_json()
                await self._redis.set(resp_key, serialized, ex=self.ttl_seconds)
                await self._redis.set(count_key, 1, ex=self.ttl_seconds)
                backend = "bypassed" if bypassed else "redis"
            except Exception as exc:
                logger.warning("Redis store failed (%s); writing to in-memory cache.", exc)
                self._store_memory(fingerprint, response.model_dump_json())
                backend = "bypassed" if bypassed else "memory"
        else:
            self._store_memory(fingerprint, response.model_dump_json())
            backend = "bypassed" if bypassed else "memory"

        response.deduplication = DeduplicationMeta(
            fingerprint=fingerprint,
            is_duplicate=False,
            occurrence_count=1,
            backend=backend,
            ttl_remaining_seconds=self.ttl_seconds,
        )
        return response

    def _store_memory(self, fingerprint: str, payload: str) -> None:
        self._memory[fingerprint] = _InMemoryEntry(
            payload=payload,
            expires_at=time.monotonic() + self.ttl_seconds,
        )

    @staticmethod
    def _hydrate_cached(
        raw_json: str,
        fingerprint: str,
        count: int,
        ttl: int,
        backend: Literal["redis", "memory"],
    ) -> TroubleshootResponse:
        cached = TroubleshootResponse.model_validate_json(raw_json)
        cached.deduplication = DeduplicationMeta(
            fingerprint=fingerprint,
            is_duplicate=True,
            occurrence_count=count,
            backend=backend,
            ttl_remaining_seconds=ttl,
        )
        return cached

    async def close(self) -> None:
        if self._redis is not None and hasattr(self._redis, "aclose"):
            await self._redis.aclose()
