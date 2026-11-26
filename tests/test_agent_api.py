"""Comprehensive test suite: classifier, sanitizer, diagnostics, validator, and full API integration."""

import base64
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from app.agent import TroubleshootingAgent
from app.classifier import ErrorClassifier, mask_secrets, sanitize_request_for_llm
from app.main import app, get_agent
from app.schemas import (
    ErrorCategory,
    HTTPContext,
    LLMRemediationDraft,
    RemediationStep,
    Severity,
    TroubleshootRequest,
)
from app.tools import DiagnosticToolkit
from app.validator import RecommendationValidator


# ═══════════════════════════════════════════════════════════════════════════════
# Helpers
# ═══════════════════════════════════════════════════════════════════════════════


def _build_fake_jwt(claims: dict) -> str:
    """Build a structurally valid JWT (header.payload.signature) with given claims."""
    header = base64.urlsafe_b64encode(json.dumps({"alg": "HS256"}).encode()).decode().rstrip("=")
    payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return f"{header}.{payload}.fakesignature"


# ═══════════════════════════════════════════════════════════════════════════════
# 1. Deterministic Classifier Tests
# ═══════════════════════════════════════════════════════════════════════════════


@pytest.mark.parametrize(
    ("status_code", "error_log", "expected_category"),
    [
        (401, None, ErrorCategory.UNAUTHORIZED_401),
        (403, None, ErrorCategory.FORBIDDEN_403),
        (429, None, ErrorCategory.RATE_LIMITED_429),
        (500, "psycopg2.OperationalError: too many clients already", ErrorCategory.INTERNAL_SERVER_500),
        (502, None, ErrorCategory.UPSTREAM_GATEWAY_5XX),
        (503, None, ErrorCategory.UPSTREAM_GATEWAY_5XX),
        (None, "httpx.ReadTimeout: timed out after 30.0s", ErrorCategory.TIMEOUT),
        (504, "Gateway Timeout", ErrorCategory.TIMEOUT),
        (408, None, ErrorCategory.TIMEOUT),
        (400, None, ErrorCategory.CLIENT_ERROR_4XX),
        (404, None, ErrorCategory.CLIENT_ERROR_4XX),
        (422, None, ErrorCategory.CLIENT_ERROR_4XX),
        (None, "ConnectionRefusedError: [Errno 111] Connection refused", ErrorCategory.NETWORK_CONNECTION),
        (None, "gaierror: Name or service not known", ErrorCategory.NETWORK_CONNECTION),
    ],
)
def test_deterministic_classifier(
    status_code: int | None, error_log: str | None, expected_category: ErrorCategory
):
    """Classifier maps HTTP statuses and log patterns to the correct error category."""
    http_ctx = (
        HTTPContext(url="https://api.example.com/v1/orders", status_code=status_code)
        if status_code
        else None
    )
    req = TroubleshootRequest(
        service_name="order-service", error_log=error_log, http_context=http_ctx
    )
    result = ErrorClassifier.classify(req)
    assert result.category == expected_category


def test_classifier_severity_varies_by_environment():
    """500 in prod → CRITICAL; 500 in dev → HIGH."""
    for env, expected_sev in [("prod", Severity.CRITICAL), ("dev", Severity.HIGH)]:
        req = TroubleshootRequest(
            service_name="svc",
            environment=env,
            http_context=HTTPContext(url="https://x.io", status_code=500),
        )
        assert ErrorClassifier.classify(req).severity == expected_sev


def test_classifier_unknown_fallback():
    """Unrecognizable error yields UNKNOWN category."""
    req = TroubleshootRequest(
        service_name="mystery",
        error_log="Something completely unexpected happened with no known signature",
    )
    result = ErrorClassifier.classify(req)
    assert result.category == ErrorCategory.UNKNOWN
    assert result.is_retryable is False


def test_classifier_retryability():
    """Timeout, 429, and 5xx are retryable; 401, 403, 4xx are not."""
    retryable_cases = [
        (429, ErrorCategory.RATE_LIMITED_429),
        (500, ErrorCategory.INTERNAL_SERVER_500),
        (502, ErrorCategory.UPSTREAM_GATEWAY_5XX),
    ]
    for status, _ in retryable_cases:
        req = TroubleshootRequest(
            service_name="svc",
            http_context=HTTPContext(url="https://x.io", status_code=status),
        )
        assert ErrorClassifier.classify(req).is_retryable is True

    non_retryable_cases = [401, 403, 400, 404]
    for status in non_retryable_cases:
        req = TroubleshootRequest(
            service_name="svc",
            http_context=HTTPContext(url="https://x.io", status_code=status),
        )
        assert ErrorClassifier.classify(req).is_retryable is False


# ═══════════════════════════════════════════════════════════════════════════════
# 2. Secret Sanitizer Tests
# ═══════════════════════════════════════════════════════════════════════════════


def test_mask_secrets_bearer_token():
    text = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig"
    masked = mask_secrets(text)
    assert "eyJhbGciOiJIUzI1NiJ9" not in masked
    assert "[REDACTED_TOKEN]" in masked


def test_mask_secrets_basic_auth():
    text = "Proxy-Authorization: Basic dXNlcjpwYXNz"
    masked = mask_secrets(text)
    assert "dXNlcjpwYXNz" not in masked
    assert "[REDACTED_BASIC]" in masked


def test_mask_secrets_api_key():
    text = "Failed with key sk-1234567890abcdefghij"
    masked = mask_secrets(text)
    assert "sk-1234567890abcdefghij" not in masked
    assert "[REDACTED_API_KEY]" in masked


def test_mask_secrets_query_params():
    text = "https://api.io/data?api_key=supersecret123&format=json"
    masked = mask_secrets(text)
    assert "supersecret123" not in masked
    assert "[REDACTED]" in masked


def test_mask_secrets_none_passthrough():
    assert mask_secrets(None) is None
    assert mask_secrets("") == ""


def test_sanitizer_redacts_tokens_and_keys():
    """Full sanitizer scrubs JWT, API keys, and sensitive headers from request payload."""
    jwt = _build_fake_jwt({"exp": 1700000000, "iss": "auth.internal"})
    req = TroubleshootRequest(
        service_name="billing-api",
        error_log=f"Failed call with Authorization: Bearer {jwt} and key sk-1234567890abcdefghij",
        http_context=HTTPContext(
            url="https://billing.internal/charge?api_key=supersecret123",
            status_code=401,
            request_headers={"Authorization": f"Bearer {jwt}", "X-Custom": "safe-value"},
        ),
    )
    sanitized = sanitize_request_for_llm(req)
    serialized = json.dumps(sanitized)

    # Secrets must be absent
    assert jwt not in serialized
    assert "supersecret123" not in serialized
    assert "sk-1234567890abcdefghij" not in serialized

    # Non-sensitive values must survive
    assert sanitized["http_context"]["request_headers"]["X-Custom"] == "safe-value"

    # Sensitive headers are fully redacted
    assert sanitized["http_context"]["request_headers"]["Authorization"] == "[REDACTED]"


# ═══════════════════════════════════════════════════════════════════════════════
# 3. Diagnostic Toolkit Tests
# ═══════════════════════════════════════════════════════════════════════════════


def test_diagnostic_tools_jwt_expiry_and_rate_limits():
    """Auth inspection decodes expired JWT; rate-limit tool computes jittered backoff."""
    expired_jwt = _build_fake_jwt(
        {"exp": 1600000000, "iss": "https://idp.example.com", "scope": "read:users"}
    )
    req = TroubleshootRequest(
        service_name="user-api",
        http_context=HTTPContext(
            url="https://api.example.com/users",
            status_code=429,
            request_headers={"Authorization": f"Bearer {expired_jwt}"},
            response_headers={"Retry-After": "20", "X-RateLimit-Remaining": "0"},
        ),
    )
    toolkit = DiagnosticToolkit(req)
    auth_info = toolkit.execute("inspect_auth_context")
    rl_info = toolkit.execute("analyze_rate_limit_headers")

    assert auth_info["is_jwt"] is True
    assert auth_info["jwt_claims_summary"]["is_expired"] is True
    assert auth_info["jwt_claims_summary"]["issuer"] == "https://idp.example.com"
    assert rl_info["recommended_backoff_seconds"] == 23.0  # 20s * 1.15 jitter buffer
    assert rl_info["remaining"] == "0"
    assert toolkit.executed_tools == ["inspect_auth_context", "analyze_rate_limit_headers"]


def test_diagnostic_no_http_context():
    """Tools gracefully handle requests with only error_log and no HTTP context."""
    req = TroubleshootRequest(
        service_name="log-only-service",
        error_log="Something broke, ConnectionRefusedError",
    )
    toolkit = DiagnosticToolkit(req)
    auth = toolkit.execute("inspect_auth_context")
    rl = toolkit.execute("analyze_rate_limit_headers")
    latency = toolkit.execute("analyze_latency_and_timeouts")

    assert auth["present"] is False
    assert rl["rate_limit_headers_found"] is False
    assert latency["latency_data_available"] is False


def test_diagnostic_latency_timeout_cliff():
    """Latency tool detects AWS API Gateway ~29s timeout cliff."""
    req = TroubleshootRequest(
        service_name="gateway-svc",
        http_context=HTTPContext(
            url="https://api.gw.io/slow",
            status_code=504,
            elapsed_ms=29500.0,
            client_timeout_ms=30000.0,
        ),
    )
    toolkit = DiagnosticToolkit(req)
    result = toolkit.execute("analyze_latency_and_timeouts")
    assert result["latency_data_available"] is True
    assert any("API Gateway" in f for f in result["findings"])


def test_diagnostic_error_signatures():
    """Error signature extractor detects DB pool exhaustion and OOM from logs."""
    req = TroubleshootRequest(
        service_name="db-svc",
        error_log="QueuePool limit of size 5 overflow 10 reached, OutOfMemoryError in worker",
        http_context=HTTPContext(
            url="https://api.db.io/query",
            status_code=500,
            response_body='{"error": "internal_error", "message": "DB pool exhausted"}',
        ),
    )
    toolkit = DiagnosticToolkit(req)
    result = toolkit.execute("extract_error_signatures")
    assert "db_connection_pool_exhausted" in result["detected_signatures"]
    assert "out_of_memory" in result["detected_signatures"]
    assert result["structured_error_fields"]["error"] == "internal_error"


def test_diagnostic_unknown_tool():
    """Requesting an unknown tool returns a structured error, not an exception."""
    req = TroubleshootRequest(service_name="svc", error_log="test")
    toolkit = DiagnosticToolkit(req)
    result = toolkit.execute("nonexistent_tool")
    assert "error" in result


# ═══════════════════════════════════════════════════════════════════════════════
# 4. Recommendation Validator Tests
# ═══════════════════════════════════════════════════════════════════════════════


def test_validator_blocks_unsafe_tls_bypass_and_sql_drop():
    """Validator rejects recommendations containing verify=False and DROP TABLE."""
    req = TroubleshootRequest(
        service_name="payments",
        http_context=HTTPContext(url="https://api.payments.io", status_code=500),
    )
    classification = ErrorClassifier.classify(req)
    unsafe_draft = LLMRemediationDraft(
        root_cause="Upstream database error and certificate mismatch in production.",
        confidence=0.9,
        steps=[
            RemediationStep(
                order=1,
                action="Disable SSL verification temporarily and reset table.",
                rationale="Bypasses broken certificate trace.",
                command_or_snippet="requests.get(url, verify=False); DROP TABLE transactions;",
            )
        ],
        verification_checks=["Check logs after deploy."],
    )
    _, report = RecommendationValidator.validate(unsafe_draft, classification)
    assert report.is_valid is False
    assert report.status == "FALLBACK_APPLIED"
    assert len(report.violations) >= 2


def test_validator_blocks_chmod_777():
    """Validator rejects overly permissive chmod 777."""
    classification = ErrorClassifier.classify(
        TroubleshootRequest(
            service_name="svc",
            http_context=HTTPContext(url="https://x.io", status_code=500),
        )
    )
    draft = LLMRemediationDraft(
        root_cause="Permission denied on log directory, need to fix permissions.",
        confidence=0.8,
        steps=[
            RemediationStep(
                order=1,
                action="Fix directory permissions for the application log folder.",
                rationale="Application cannot write to its log directory.",
                command_or_snippet="chmod -R 777 /var/log/app",
            )
        ],
        verification_checks=["Check log directory is writable."],
    )
    _, report = RecommendationValidator.validate(draft, classification)
    assert report.is_valid is False
    assert any("777" in v for v in report.violations)


def test_validator_blocks_insecure_curl():
    """Validator rejects curl --insecure / -k recommendations."""
    classification = ErrorClassifier.classify(
        TroubleshootRequest(
            service_name="svc",
            http_context=HTTPContext(url="https://x.io", status_code=500),
        )
    )
    draft = LLMRemediationDraft(
        root_cause="TLS certificate error when connecting to upstream health endpoint.",
        confidence=0.85,
        steps=[
            RemediationStep(
                order=1,
                action="Test the upstream endpoint connectivity to check health status.",
                rationale="Need to verify endpoint is reachable despite cert issues.",
                command_or_snippet="curl -k https://upstream.io/health",
            )
        ],
        verification_checks=["Check upstream health response."],
    )
    _, report = RecommendationValidator.validate(draft, classification)
    assert report.is_valid is False
    assert any("insecure" in v.lower() or "-k" in v for v in report.violations)


def test_validator_passes_safe_remediation():
    """A safe, coherent remediation draft passes validation cleanly."""
    classification = ErrorClassifier.classify(
        TroubleshootRequest(
            service_name="auth-svc",
            http_context=HTTPContext(url="https://api.auth.io/token", status_code=401),
        )
    )
    safe_draft = LLMRemediationDraft(
        root_cause="JWT access token has expired; the exp claim is in the past.",
        confidence=0.95,
        steps=[
            RemediationStep(
                order=1,
                action="Refresh the OAuth2 access token using the refresh_token grant.",
                rationale="The expired JWT credential must be rotated before retry.",
            )
        ],
        verification_checks=["Confirm new token exp claim is in the future."],
    )
    _, report = RecommendationValidator.validate(safe_draft, classification)
    assert report.is_valid is True
    assert report.status == "PASSED"
    assert len(report.violations) == 0


def test_validator_scrubs_leaked_secrets():
    """Validator scrubs accidentally echoed API keys from remediation text."""
    classification = ErrorClassifier.classify(
        TroubleshootRequest(
            service_name="svc",
            http_context=HTTPContext(url="https://x.io", status_code=401),
        )
    )
    draft = LLMRemediationDraft(
        root_cause="Authentication failed for token sk-1234567890abcdefghij which is expired.",
        confidence=0.9,
        steps=[
            RemediationStep(
                order=1,
                action="Replace the expired auth credential with a fresh token.",
                rationale="Token has expired and needs rotation.",
            )
        ],
        verification_checks=["Verify new token works."],
    )
    sanitized_draft, _ = RecommendationValidator.validate(draft, classification)
    assert "sk-1234567890abcdefghij" not in sanitized_draft.root_cause
    assert "[REDACTED_API_KEY]" in sanitized_draft.root_cause


def test_deterministic_fallback_covers_major_categories():
    """Deterministic fallback runbooks exist for all major error categories."""
    for category in [
        ErrorCategory.UNAUTHORIZED_401,
        ErrorCategory.FORBIDDEN_403,
        ErrorCategory.RATE_LIMITED_429,
        ErrorCategory.TIMEOUT,
        ErrorCategory.UNKNOWN,
    ]:
        classification = ErrorClassifier.classify(
            TroubleshootRequest(
                service_name="fallback-test",
                http_context=HTTPContext(
                    url="https://x.io",
                    status_code=(
                        {
                            ErrorCategory.UNAUTHORIZED_401: 401,
                            ErrorCategory.FORBIDDEN_403: 403,
                            ErrorCategory.RATE_LIMITED_429: 429,
                            ErrorCategory.TIMEOUT: 504,
                        }.get(category, 200)
                    ),
                )
                if category != ErrorCategory.UNKNOWN
                else None,
                error_log="unknown error" if category == ErrorCategory.UNKNOWN else None,
            )
        )
        fb = RecommendationValidator.build_deterministic_fallback(classification)
        assert len(fb.steps) >= 1
        assert len(fb.verification_checks) >= 1
        assert fb.confidence == 0.75


# ═══════════════════════════════════════════════════════════════════════════════
# 5. FastAPI Endpoint Integration Tests
# ═══════════════════════════════════════════════════════════════════════════════


def test_health_endpoint():
    """Health probe returns 200 with correct service name."""
    client = TestClient(app)
    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "healthy"
    assert body["service"] == "api-troubleshooting-agent"


def test_correlation_id_propagation():
    """X-Request-ID header is echoed if provided, or generated if absent."""
    client = TestClient(app)

    # Provided ID is propagated
    resp = client.get("/health", headers={"X-Request-ID": "test-req-123"})
    assert resp.headers["X-Request-ID"] == "test-req-123"

    # Auto-generated if absent
    resp2 = client.get("/health")
    assert "X-Request-ID" in resp2.headers
    assert len(resp2.headers["X-Request-ID"]) > 0


def test_classify_endpoint():
    """POST /api/v1/classify returns correct deterministic classification."""
    client = TestClient(app)
    resp = client.post(
        "/api/v1/classify",
        json={
            "service_name": "order-svc",
            "http_context": {
                "url": "https://api.orders.io/v1",
                "status_code": 429,
            },
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["category"] == "RATE_LIMITED_429"
    assert body["is_retryable"] is True


def test_classify_endpoint_validation_error():
    """POST /api/v1/classify rejects payload missing both error_log and http_context."""
    client = TestClient(app)
    resp = client.post(
        "/api/v1/classify",
        json={"service_name": "bad-svc"},
    )
    assert resp.status_code == 422


def test_troubleshoot_endpoint_fallback_mode():
    """POST /api/v1/troubleshoot works in fallback mode when no LLM key is configured."""
    # Inject an agent with no LLM client
    app.dependency_overrides[get_agent] = lambda: TroubleshootingAgent(llm_client=None)
    client = TestClient(app)

    resp = client.post(
        "/api/v1/troubleshoot",
        json={
            "service_name": "auth-service",
            "environment": "prod",
            "http_context": {
                "url": "https://api.auth.io/token",
                "status_code": 401,
                "request_headers": {"Authorization": "Bearer expired.jwt.token"},
            },
        },
    )
    app.dependency_overrides.clear()

    assert resp.status_code == 200
    body = resp.json()
    assert body["classification"]["category"] == "UNAUTHORIZED_401"
    assert body["validation"]["status"] == "FALLBACK_APPLIED"
    assert len(body["remediation_steps"]) >= 1
    assert len(body["diagnostics_executed"]) >= 1


def test_troubleshoot_endpoint_with_tool_call_and_validation():
    """Full mocked OpenAI flow: tool call → valid JSON → passes validation."""
    # Mock a 2-turn OpenAI flow:
    # Turn 1: LLM invokes `analyze_rate_limit_headers`
    # Turn 2: LLM returns valid structured JSON
    tool_call_msg = SimpleNamespace(
        content=None,
        tool_calls=[
            SimpleNamespace(
                id="call_abc123",
                function=SimpleNamespace(name="analyze_rate_limit_headers", arguments="{}"),
            )
        ],
        model_dump=lambda exclude_none=True: {
            "role": "assistant",
            "tool_calls": [
                {
                    "id": "call_abc123",
                    "type": "function",
                    "function": {"name": "analyze_rate_limit_headers", "arguments": "{}"},
                }
            ],
        },
    )

    valid_llm_json = json.dumps(
        {
            "root_cause": (
                "Burst quota exhausted on /v1/search; upstream returned "
                "Retry-After of 10 seconds."
            ),
            "confidence": 0.94,
            "steps": [
                {
                    "order": 1,
                    "action": (
                        "Pause retries for 11.5 seconds using full-jitter "
                        "exponential backoff."
                    ),
                    "rationale": (
                        "Respects the Retry-After header and avoids "
                        "synchronized retry storms."
                    ),
                    "command_or_snippet": "await asyncio.sleep(11.5)",
                }
            ],
            "verification_checks": [
                "Confirm X-RateLimit-Remaining > 0 on subsequent requests."
            ],
        }
    )

    final_msg = SimpleNamespace(content=valid_llm_json, tool_calls=None)

    mock_openai = SimpleNamespace(
        chat=SimpleNamespace(
            completions=SimpleNamespace(
                create=AsyncMock(
                    side_effect=[
                        SimpleNamespace(choices=[SimpleNamespace(message=tool_call_msg)]),
                        SimpleNamespace(choices=[SimpleNamespace(message=final_msg)]),
                    ]
                )
            )
        )
    )

    app.dependency_overrides[get_agent] = lambda: TroubleshootingAgent(
        llm_client=mock_openai  # type: ignore[arg-type]
    )
    client = TestClient(app)

    resp = client.post(
        "/api/v1/troubleshoot",
        json={
            "service_name": "search-service",
            "environment": "prod",
            "http_context": {
                "method": "GET",
                "url": "https://api.partner.com/v1/search",
                "status_code": 429,
                "response_headers": {
                    "Retry-After": "10",
                    "X-RateLimit-Remaining": "0",
                },
            },
        },
    )
    app.dependency_overrides.clear()

    assert resp.status_code == 200
    body = resp.json()
    assert body["classification"]["category"] == "RATE_LIMITED_429"
    assert "analyze_rate_limit_headers" in body["diagnostics_executed"]
    assert body["validation"]["status"] == "PASSED"
    assert body["validation"]["is_valid"] is True
    assert body["confidence"] == 0.94
    assert "incident_id" in body
    assert body["incident_id"].startswith("inc_")


def test_troubleshoot_endpoint_llm_exception_fallback():
    """When LLM raises an exception, agent falls back to deterministic runbook."""
    mock_openai = SimpleNamespace(
        chat=SimpleNamespace(
            completions=SimpleNamespace(
                create=AsyncMock(side_effect=RuntimeError("LLM service unavailable"))
            )
        )
    )

    app.dependency_overrides[get_agent] = lambda: TroubleshootingAgent(
        llm_client=mock_openai  # type: ignore[arg-type]
    )
    client = TestClient(app)

    resp = client.post(
        "/api/v1/troubleshoot",
        json={
            "service_name": "payment-svc",
            "environment": "prod",
            "http_context": {
                "url": "https://api.pay.io/charge",
                "status_code": 500,
            },
        },
    )
    app.dependency_overrides.clear()

    assert resp.status_code == 200
    body = resp.json()
    assert body["classification"]["category"] == "INTERNAL_SERVER_500"
    assert body["validation"]["status"] == "FALLBACK_APPLIED"
    assert any("RuntimeError" in v for v in body["validation"]["violations"])
    assert len(body["remediation_steps"]) >= 1


# ═══════════════════════════════════════════════════════════════════════════════
# 6. Schema Validation Tests
# ═══════════════════════════════════════════════════════════════════════════════


def test_troubleshoot_request_requires_log_or_context():
    """TroubleshootRequest rejects payloads with neither error_log nor http_context."""
    with pytest.raises(ValueError, match="At least one"):
        TroubleshootRequest(service_name="bad-svc")


def test_http_context_rejects_invalid_status():
    """HTTPContext rejects status codes outside 100-599."""
    with pytest.raises(Exception):
        HTTPContext(url="https://x.io", status_code=999)

    with pytest.raises(Exception):
        HTTPContext(url="https://x.io", status_code=50)


def test_remediation_step_min_length():
    """RemediationStep enforces minimum length on action and rationale."""
    with pytest.raises(Exception):
        RemediationStep(order=1, action="hi", rationale="hello world action rationale")

    with pytest.raises(Exception):
        RemediationStep(order=1, action="valid action text", rationale="hi")
