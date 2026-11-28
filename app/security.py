import hashlib
import logging
import os
import secrets
import time
from typing import Any

from fastapi import HTTPException, Request, Response, status
from fastapi.security import APIKeyHeader
from redis.asyncio import Redis

from app.metrics import DEFAULT_METRICS, MetricsCollector

logger = logging.getLogger(__name__)

API_KEY_HEADER = APIKeyHeader(
    name="X-API-Key",
    auto_error=False,
    description="API key required for /api/v1/* endpoints when AGENT_API_KEYS is configured.",
)


def _extract_client_ip(request: Request) -> str:
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


class APIKeyGuard:
    """Validates X-API-Key headers using constant-time comparison."""

    def __init__(self, api_keys: list[str] | set[str] | None = None) -> None:
        if api_keys is not None:
            parsed = [k.strip() for k in api_keys if k and k.strip()]
        else:
            raw = os.getenv("AGENT_API_KEYS", "")
            parsed = [k.strip() for k in raw.split(",") if k.strip()]
        self.api_keys: tuple[str, ...] = tuple(parsed)

    @property
    def is_enabled(self) -> bool:
        return len(self.api_keys) > 0

    def authenticate(
        self,
        request: Request,
        api_key: str | None,
        metrics: MetricsCollector | None = None,
    ) -> str:
        collector = metrics or DEFAULT_METRICS

        if not self.is_enabled:
            if api_key:
                key_hash = hashlib.sha256(api_key.encode("utf-8")).hexdigest()[:12]
                return f"key:{key_hash}"
            return f"ip:{_extract_client_ip(request)}"

        if not api_key:
            collector.auth_failures_total.labels(reason="missing_key").inc()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing X-API-Key header.",
                headers={"WWW-Authenticate": "ApiKey"},
            )

        matched = any(secrets.compare_digest(api_key, candidate) for candidate in self.api_keys)
        if not matched:
            collector.auth_failures_total.labels(reason="invalid_key").inc()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid API key.",
            )

        key_hash = hashlib.sha256(api_key.encode("utf-8")).hexdigest()[:12]
        return f"key:{key_hash}"


class InboundRateLimiter:
    """Fixed-window inbound rate limiter backed by Redis with automatic in-memory fallback."""

    def __init__(
        self,
        max_requests: int | None = None,
        window_seconds: int | None = None,
        redis_client: Any | None = None,
        redis_url: str | None = None,
    ) -> None:
        self.max_requests = max_requests or int(os.getenv("INBOUND_RATE_LIMIT_REQUESTS", "60"))
        self.window_seconds = window_seconds or int(
            os.getenv("INBOUND_RATE_LIMIT_WINDOW_SECONDS", "60")
        )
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
        self._memory_windows: dict[str, tuple[int, int]] = {}

    async def check_or_raise(
        self,
        request: Request,
        response: Response,
        caller_id: str,
        metrics: MetricsCollector | None = None,
    ) -> None:
        collector = metrics or DEFAULT_METRICS
        allowed, remaining, reset_epoch, retry_after = await self._consume(caller_id)

        rate_headers = {
            "X-RateLimit-Limit": str(self.max_requests),
            "X-RateLimit-Remaining": str(remaining),
            "X-RateLimit-Reset": str(reset_epoch),
        }

        if not allowed:
            route_obj = request.scope.get("route")
            route_template = getattr(route_obj, "path", request.url.path)
            collector.inbound_rate_limit_exceeded_total.labels(route=route_template).inc()
            rate_headers["Retry-After"] = str(retry_after)
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=(
                    f"Inbound rate limit exceeded ({self.max_requests} requests per "
                    f"{self.window_seconds}s). Retry after {retry_after}s."
                ),
                headers=rate_headers,
            )

        for header_name, header_val in rate_headers.items():
            response.headers[header_name] = header_val

    async def _consume(self, caller_id: str) -> tuple[bool, int, int, int]:
        now = int(time.time())
        window_id = now // self.window_seconds
        reset_epoch = (window_id + 1) * self.window_seconds
        retry_after = max(1, reset_epoch - now)
        bucket_key = f"troubleshoot:ratelimit:{caller_id}:{window_id}"

        count: int | None = None
        if self._redis is not None:
            try:
                count = int(await self._redis.incr(bucket_key))
                if count == 1:
                    await self._redis.expire(bucket_key, self.window_seconds + 2)
            except Exception as exc:
                logger.warning("Redis rate limiter unavailable (%s); using memory fallback.", exc)
                count = None

        if count is None:
            count = self._consume_memory(bucket_key, reset_epoch, now)

        remaining = max(0, self.max_requests - count)
        allowed = count <= self.max_requests
        return allowed, remaining, reset_epoch, retry_after

    def _consume_memory(self, bucket_key: str, reset_epoch: int, now: int) -> int:
        if len(self._memory_windows) > 4096:
            self._memory_windows = {k: v for k, v in self._memory_windows.items() if v[1] > now}
        current_count, stored_reset = self._memory_windows.get(bucket_key, (0, reset_epoch))
        new_count = current_count + 1
        self._memory_windows[bucket_key] = (new_count, stored_reset)
        return new_count

    async def close(self) -> None:
        if self._redis is not None and hasattr(self._redis, "aclose"):
            await self._redis.aclose()
