"""Deterministic error triage, PII/secret sanitization, and HTTP status classification."""

import re
from typing import Any

from app.schemas import (
    ClassificationResult,
    ErrorCategory,
    Severity,
    TroubleshootRequest,
)

# ── Header names that must always be redacted before LLM transit ──
SENSITIVE_HEADER_NAMES = {
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "api-key",
    "cookie",
    "set-cookie",
    "x-auth-token",
}

# ── Regex patterns that mask credentials in free-text fields ──
SECRET_PATTERNS = [
    (re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE), r"\1[REDACTED_TOKEN]"),
    (re.compile(r"(Basic\s+)[A-Za-z0-9+/]+=*", re.IGNORECASE), r"\1[REDACTED_BASIC]"),
    (re.compile(r"(sk-[A-Za-z0-9]{16,})"), "[REDACTED_API_KEY]"),
    (
        re.compile(r"([?&](?:api_key|token|secret|password)=)[^&\s]+", re.IGNORECASE),
        r"\1[REDACTED]",
    ),
]

TIMEOUT_REGEX = re.compile(
    r"(timed?\s*out|TimeoutError|ReadTimeout|ConnectTimeout"
    r"|DeadlineExceeded|context deadline exceeded)",
    re.IGNORECASE,
)

NETWORK_REGEX = re.compile(
    r"(ConnectionRefusedError|ECONNREFUSED|ECONNRESET"
    r"|NameResolutionError|gaierror|CERTIFICATE_VERIFY_FAILED)",
    re.IGNORECASE,
)


def mask_secrets(text: str | None) -> str | None:
    """Replace sensitive tokens, API keys, and query-string secrets with safe placeholders."""
    if not text:
        return text
    masked = text
    for pattern, replacement in SECRET_PATTERNS:
        masked = pattern.sub(replacement, masked)
    return masked


def sanitize_request_for_llm(req: TroubleshootRequest) -> dict[str, Any]:
    """Produce a credential-scrubbed dictionary safe for external LLM prompts."""
    payload: dict[str, Any] = {
        "service_name": req.service_name,
        "environment": req.environment,
        "error_log": mask_secrets(req.error_log),
    }
    if req.http_context:
        ctx = req.http_context
        safe_req_headers = {
            k: (
                "[REDACTED]"
                if k.lower() in SENSITIVE_HEADER_NAMES
                else mask_secrets(v) or ""
            )
            for k, v in ctx.request_headers.items()
        }
        safe_resp_headers = {
            k: (
                "[REDACTED]"
                if k.lower() in SENSITIVE_HEADER_NAMES
                else mask_secrets(v) or ""
            )
            for k, v in ctx.response_headers.items()
        }
        payload["http_context"] = {
            "method": ctx.method,
            "url": mask_secrets(ctx.url),
            "status_code": ctx.status_code,
            "request_headers": safe_req_headers,
            "response_headers": safe_resp_headers,
            "response_body": mask_secrets(ctx.response_body),
            "elapsed_ms": ctx.elapsed_ms,
            "client_timeout_ms": ctx.client_timeout_ms,
        }
    return payload


class ErrorClassifier:
    """Sub-millisecond deterministic classifier for HTTP statuses and runtime error logs."""

    @staticmethod
    def classify(req: TroubleshootRequest) -> ClassificationResult:
        status = req.http_context.status_code if req.http_context else None
        log_blob = (
            f"{req.error_log or ''} "
            f"{(req.http_context.response_body or '') if req.http_context else ''}"
        )
        indicators: dict[str, Any] = {"status_code": status}

        # 1. Explicit Timeout checks (HTTP 408, 504, or exception traces)
        if status in (408, 504) or TIMEOUT_REGEX.search(log_blob):
            indicators["timeout_detected"] = True
            return ClassificationResult(
                category=ErrorCategory.TIMEOUT,
                severity=Severity.HIGH if req.environment == "prod" else Severity.MEDIUM,
                summary="Request exceeded client or gateway time budget before upstream completion.",
                is_retryable=True,
                extracted_indicators=indicators,
            )

        # 2. Authentication (401)
        if status == 401 or re.search(r"\b401\s+Unauthorized\b", log_blob, re.IGNORECASE):
            return ClassificationResult(
                category=ErrorCategory.UNAUTHORIZED_401,
                severity=Severity.HIGH,
                summary="Authentication failed due to missing, malformed, or expired credentials.",
                is_retryable=False,
                extracted_indicators=indicators,
            )

        # 3. Authorization / Permissions (403)
        if status == 403 or re.search(r"\b403\s+Forbidden\b", log_blob, re.IGNORECASE):
            return ClassificationResult(
                category=ErrorCategory.FORBIDDEN_403,
                severity=Severity.HIGH,
                summary=(
                    "Caller identity is authenticated but lacks required scopes, "
                    "RBAC, or IP allowlisting."
                ),
                is_retryable=False,
                extracted_indicators=indicators,
            )

        # 4. Rate Limiting (429)
        if status == 429 or re.search(
            r"(429\s+Too Many Requests|rate\s*limit\s*exceeded)", log_blob, re.IGNORECASE
        ):
            return ClassificationResult(
                category=ErrorCategory.RATE_LIMITED_429,
                severity=Severity.MEDIUM,
                summary="Request throttled by API quota or burst rate limiter.",
                is_retryable=True,
                extracted_indicators=indicators,
            )

        # 5. Internal Server Error (500)
        if status == 500:
            return ClassificationResult(
                category=ErrorCategory.INTERNAL_SERVER_500,
                severity=Severity.CRITICAL if req.environment == "prod" else Severity.HIGH,
                summary="Unhandled server-side exception or database/dependency failure.",
                is_retryable=True,
                extracted_indicators=indicators,
            )

        # 6. Upstream Gateway / Availability (502, 503)
        if status in (502, 503):
            return ClassificationResult(
                category=ErrorCategory.UPSTREAM_GATEWAY_5XX,
                severity=Severity.CRITICAL if req.environment == "prod" else Severity.HIGH,
                summary=(
                    "Upstream service unavailable, overloaded, or returning "
                    "invalid gateway responses."
                ),
                is_retryable=True,
                extracted_indicators=indicators,
            )

        # 7. Other 4xx Client Errors (400, 404, 409, 422, etc.)
        if status is not None and 400 <= status < 500:
            return ClassificationResult(
                category=ErrorCategory.CLIENT_ERROR_4XX,
                severity=Severity.LOW,
                summary=(
                    f"Client request rejected with HTTP {status} "
                    f"(schema, resource, or state conflict)."
                ),
                is_retryable=False,
                extracted_indicators=indicators,
            )

        # 8. Transport / DNS / TLS Errors
        if NETWORK_REGEX.search(log_blob):
            return ClassificationResult(
                category=ErrorCategory.NETWORK_CONNECTION,
                severity=Severity.HIGH,
                summary=(
                    "Transport-level failure (DNS resolution, TCP connection "
                    "refused/reset, or TLS handshake)."
                ),
                is_retryable=True,
                extracted_indicators=indicators,
            )

        return ClassificationResult(
            category=ErrorCategory.UNKNOWN,
            severity=Severity.MEDIUM,
            summary="Unclassified API anomaly requiring deep contextual inspection.",
            is_retryable=False,
            extracted_indicators=indicators,
        )
