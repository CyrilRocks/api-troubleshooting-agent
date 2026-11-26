"""Structured diagnostic functions exposed as LLM tool-calling definitions."""

import base64
import json
import re
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any

from app.schemas import TroubleshootRequest

# ── OpenAI-compatible tool definitions ──
TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "inspect_auth_context",
            "description": (
                "Inspects authentication headers and WWW-Authenticate challenges. Safely decodes "
                "non-sensitive JWT metadata (expiration, issuer, scopes) without exposing raw secrets."
            ),
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "analyze_rate_limit_headers",
            "description": (
                "Parses Retry-After, X-RateLimit-Remaining, and X-RateLimit-Reset headers to compute "
                "exact wait durations and quota exhaustion metrics."
            ),
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "analyze_latency_and_timeouts",
            "description": (
                "Compares observed elapsed_ms against client timeout settings and standard cloud "
                "gateway timeout cliffs (e.g., 29s API Gateway, 60s ALB/Nginx)."
            ),
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "extract_error_signatures",
            "description": (
                "Parses structured JSON error payloads and scans logs for known infrastructure "
                "signatures (DB pool exhaustion, Redis failures, TLS errors, OOM, CORS)."
            ),
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
]


class DiagnosticToolkit:
    """Executes deterministic diagnostics on raw context in memory, returning safe structured facts."""

    def __init__(self, request: TroubleshootRequest) -> None:
        self.req = request
        self.executed_tools: list[str] = []

    def execute(self, tool_name: str) -> dict[str, Any]:
        dispatch = {
            "inspect_auth_context": self.inspect_auth_context,
            "analyze_rate_limit_headers": self.analyze_rate_limit_headers,
            "analyze_latency_and_timeouts": self.analyze_latency_and_timeouts,
            "extract_error_signatures": self.extract_error_signatures,
        }
        if tool_name not in dispatch:
            return {"error": f"Unknown diagnostic tool: {tool_name}"}
        self.executed_tools.append(tool_name)
        return dispatch[tool_name]()

    def _headers_lower(self, headers: dict[str, str]) -> dict[str, str]:
        return {k.lower(): v for k, v in headers.items()}

    # ── Tool: inspect_auth_context ──
    def inspect_auth_context(self) -> dict[str, Any]:
        if not self.req.http_context:
            return {"present": False, "detail": "No HTTP context provided."}
        req_h = self._headers_lower(self.req.http_context.request_headers)
        resp_h = self._headers_lower(self.req.http_context.response_headers)

        result: dict[str, Any] = {
            "has_authorization_header": "authorization" in req_h,
            "has_api_key_header": any(k in req_h for k in ("x-api-key", "api-key")),
            "www_authenticate_challenge": resp_h.get("www-authenticate"),
        }

        auth_val = req_h.get("authorization", "").strip()
        if auth_val:
            parts = auth_val.split(" ", 1)
            result["scheme"] = parts[0]
            if len(parts) == 2 and parts[0].lower() == "bearer":
                token = parts[1].strip()
                jwt_segments = token.split(".")
                if len(jwt_segments) == 3:
                    result["is_jwt"] = True
                    result.update(self._decode_safe_jwt_claims(jwt_segments[1]))
                else:
                    result["is_jwt"] = False
        return result

    @staticmethod
    def _decode_safe_jwt_claims(payload_segment: str) -> dict[str, Any]:
        try:
            padded = payload_segment + "=" * (-len(payload_segment) % 4)
            claims = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))
            now_ts = int(datetime.now(timezone.utc).timestamp())
            exp = claims.get("exp")
            info: dict[str, Any] = {
                "issuer": claims.get("iss"),
                "audience": claims.get("aud"),
                "scopes": claims.get("scope") or claims.get("scp"),
            }
            if isinstance(exp, (int, float)):
                info["is_expired"] = now_ts >= exp
                info["seconds_until_expiry"] = int(exp - now_ts)
            return {"jwt_claims_summary": info}
        except Exception:
            return {"jwt_decode_error": "Malformed JWT payload encoding."}

    # ── Tool: analyze_rate_limit_headers ──
    def analyze_rate_limit_headers(self) -> dict[str, Any]:
        if not self.req.http_context:
            return {"rate_limit_headers_found": False}
        resp_h = self._headers_lower(self.req.http_context.response_headers)

        retry_after = resp_h.get("retry-after")
        remaining = resp_h.get("x-ratelimit-remaining") or resp_h.get("ratelimit-remaining")
        limit = resp_h.get("x-ratelimit-limit") or resp_h.get("ratelimit-limit")
        reset = resp_h.get("x-ratelimit-reset") or resp_h.get("ratelimit-reset")

        wait_seconds: float | None = None
        now = datetime.now(timezone.utc)
        if retry_after:
            if retry_after.isdigit():
                wait_seconds = float(retry_after)
            else:
                try:
                    dt = parsedate_to_datetime(retry_after)
                    wait_seconds = max(0.0, (dt - now).total_seconds())
                except Exception:
                    wait_seconds = None
        elif reset and reset.isdigit():
            reset_val = int(reset)
            # Handle epoch seconds vs delta seconds
            if reset_val > 1_000_000_000:
                wait_seconds = float(max(0, reset_val - int(now.timestamp())))
            else:
                wait_seconds = float(reset_val)

        return {
            "rate_limit_headers_found": any(
                x is not None for x in (retry_after, remaining, limit, reset)
            ),
            "limit": limit,
            "remaining": remaining,
            "raw_retry_after": retry_after,
            "recommended_backoff_seconds": (
                round(wait_seconds * 1.15, 2) if wait_seconds is not None else 5.0
            ),
        }

    # ── Tool: analyze_latency_and_timeouts ──
    def analyze_latency_and_timeouts(self) -> dict[str, Any]:
        ctx = self.req.http_context
        if not ctx or ctx.elapsed_ms is None:
            return {"latency_data_available": False}

        elapsed = ctx.elapsed_ms
        client_to = ctx.client_timeout_ms
        findings: list[str] = []

        if client_to and elapsed >= client_to * 0.95:
            findings.append(
                f"Elapsed time ({elapsed}ms) hit client-configured timeout ({client_to}ms)."
            )
        if 28_500 <= elapsed <= 30_500:
            findings.append(
                "Elapsed time (~29-30s) matches AWS API Gateway / Heroku hard timeout cliff."
            )
        if 59_000 <= elapsed <= 61_000:
            findings.append(
                "Elapsed time (~60s) matches standard ALB / Nginx proxy_read_timeout default."
            )

        return {
            "latency_data_available": True,
            "elapsed_ms": elapsed,
            "client_timeout_ms": client_to,
            "findings": findings,
            "non_idempotent_method_risk": ctx.method in ("POST", "PATCH"),
        }

    # ── Tool: extract_error_signatures ──
    def extract_error_signatures(self) -> dict[str, Any]:
        signatures: list[str] = []
        parsed_body: dict[str, Any] | None = None

        if self.req.http_context and self.req.http_context.response_body:
            try:
                data = json.loads(self.req.http_context.response_body)
                if isinstance(data, dict):
                    parsed_body = {
                        k: data[k]
                        for k in (
                            "error", "code", "error_code", "message",
                            "detail", "details", "request_id",
                        )
                        if k in data
                    }
            except json.JSONDecodeError:
                pass

        blob = (
            f"{self.req.error_log or ''} "
            f"{(self.req.http_context.response_body or '') if self.req.http_context else ''}"
        )

        known_patterns = {
            "db_connection_pool_exhausted": (
                r"(QueuePool limit|too many clients already"
                r"|HikariPool.*Connection is not available)"
            ),
            "redis_unavailable": (
                r"(RedisClusterException|ConnectionError.*6379"
                r"|READONLY You can't write against a read only replica)"
            ),
            "tls_certificate_error": (
                r"(CERTIFICATE_VERIFY_FAILED|CERT_HAS_EXPIRED|Hostname mismatch)"
            ),
            "dns_resolution_failure": (
                r"(Name or service not known|Temporary failure in name resolution|NXDOMAIN)"
            ),
            "out_of_memory": (
                r"(OutOfMemoryError|MemoryError|Cannot allocate memory|OOMKilled)"
            ),
            "jwt_signature_or_expiry": (
                r"(TokenExpiredError|JsonWebTokenError|InvalidSignatureError|jwt expired)"
            ),
        }
        for label, pattern in known_patterns.items():
            if re.search(pattern, blob, re.IGNORECASE):
                signatures.append(label)

        return {"structured_error_fields": parsed_body, "detected_signatures": signatures}
