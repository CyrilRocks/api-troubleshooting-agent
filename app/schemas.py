"""Strict Pydantic v2 data contracts for the API Troubleshooting Agent."""

from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class ErrorCategory(StrEnum):
    UNAUTHORIZED_401 = "UNAUTHORIZED_401"
    FORBIDDEN_403 = "FORBIDDEN_403"
    RATE_LIMITED_429 = "RATE_LIMITED_429"
    CLIENT_ERROR_4XX = "CLIENT_ERROR_4XX"
    INTERNAL_SERVER_500 = "INTERNAL_SERVER_500"
    UPSTREAM_GATEWAY_5XX = "UPSTREAM_GATEWAY_5XX"
    TIMEOUT = "TIMEOUT"
    NETWORK_CONNECTION = "NETWORK_CONNECTION"
    UNKNOWN = "UNKNOWN"


class Severity(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class HTTPContext(BaseModel):
    model_config = ConfigDict(extra="forbid")

    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"] = "GET"
    url: str = Field(..., min_length=1, examples=["https://api.payments.internal/v1/charges"])
    status_code: int | None = Field(default=None, ge=100, le=599)
    request_headers: dict[str, str] = Field(default_factory=dict)
    response_headers: dict[str, str] = Field(default_factory=dict)
    response_body: str | None = Field(default=None, max_length=20_000)
    elapsed_ms: float | None = Field(default=None, ge=0)
    client_timeout_ms: float | None = Field(default=None, gt=0)


class TroubleshootRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    service_name: str = Field(..., min_length=1, max_length=120)
    environment: Literal["dev", "staging", "prod"] = "prod"
    error_log: str | None = Field(default=None, max_length=30_000)
    http_context: HTTPContext | None = None
    force_refresh: bool = Field(
        default=False,
        description="Bypass Redis/memory deduplication cache and force a fresh analysis.",
    )

    @model_validator(mode="after")
    def require_log_or_http_context(self) -> "TroubleshootRequest":
        if not self.error_log and not self.http_context:
            raise ValueError("At least one of 'error_log' or 'http_context' must be provided.")
        return self


class ClassificationResult(BaseModel):
    category: ErrorCategory
    severity: Severity
    summary: str
    is_retryable: bool
    extracted_indicators: dict[str, Any] = Field(default_factory=dict)


class RemediationStep(BaseModel):
    order: int = Field(..., ge=1)
    action: str = Field(..., min_length=5)
    rationale: str = Field(..., min_length=5)
    command_or_snippet: str | None = None


class LLMRemediationDraft(BaseModel):
    root_cause: str = Field(..., min_length=10)
    confidence: float = Field(..., ge=0.0, le=1.0)
    steps: list[RemediationStep] = Field(..., min_length=1)
    verification_checks: list[str] = Field(..., min_length=1)


class ValidationReport(BaseModel):
    is_valid: bool
    status: Literal["PASSED", "CORRECTED_ON_RETRY", "FALLBACK_APPLIED"]
    violations: list[str] = Field(default_factory=list)


class RunbookMatch(BaseModel):
    source_file: str
    section: str
    score: float
    excerpt: str


class DeduplicationMeta(BaseModel):
    fingerprint: str
    is_duplicate: bool
    occurrence_count: int = Field(..., ge=1)
    backend: Literal["redis", "memory", "bypassed"]
    ttl_remaining_seconds: int = Field(default=0, ge=0)


class ChannelDelivery(BaseModel):
    channel: Literal["slack", "pagerduty"]
    delivered: bool
    status_code: int | None = None
    detail: str


class NotificationReport(BaseModel):
    triggered: bool = False
    suppressed_reason: str | None = None
    deliveries: list[ChannelDelivery] = Field(default_factory=list)


class TroubleshootResponse(BaseModel):
    incident_id: str
    classification: ClassificationResult
    diagnostics_executed: list[str]
    retrieved_runbooks: list[RunbookMatch] = Field(default_factory=list)
    root_cause: str
    confidence: float
    remediation_steps: list[RemediationStep]
    verification_checks: list[str]
    validation: ValidationReport
    deduplication: DeduplicationMeta
    notifications: NotificationReport = Field(default_factory=NotificationReport)
