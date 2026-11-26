import base64
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi.testclient import TestClient
from prometheus_client import CollectorRegistry

from app.agent import TroubleshootingAgent
from app.classifier import ErrorClassifier, sanitize_request_for_llm
from app.dedup import IncidentDeduplicator, compute_incident_fingerprint
from app.main import (
    app,
    get_agent,
    get_api_key_guard,
    get_metrics,
    get_rate_limiter,
)
from app.metrics import MetricsCollector
from app.notifier import IncidentNotifier
from app.rag import RunbookRetriever
from app.schemas import (
    ErrorCategory,
    HTTPContext,
    LLMRemediationDraft,
    RemediationStep,
    Severity,
    TroubleshootRequest,
)
from app.security import APIKeyGuard, InboundRateLimiter
from app.tools import DiagnosticToolkit
from app.validator import RecommendationValidator


def _build_fake_jwt(claims: dict) -> str:
    header = base64.urlsafe_b64encode(json.dumps({"alg": "HS256"}).encode()).decode().rstrip("=")
    payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return f"{header}.{payload}.fakesignature"


@pytest.mark.parametrize(
    ("status_code", "error_log", "expected_category"),
    [
        (401, None, ErrorCategory.UNAUTHORIZED_401),
        (403, None, ErrorCategory.FORBIDDEN_403),
        (429, None, ErrorCategory.RATE_LIMITED_429),
        (
            500,
            "psycopg2.OperationalError: too many clients already",
            ErrorCategory.INTERNAL_SERVER_500,
        ),
        (503, None, ErrorCategory.UPSTREAM_GATEWAY_5XX),
        (None, "httpx.ReadTimeout: timed out after 30.0s", ErrorCategory.TIMEOUT),
        (504, "Gateway Timeout", ErrorCategory.TIMEOUT),
    ],
)
def test_deterministic_classifier(status_code, error_log, expected_category):
    http_ctx = (
        HTTPContext(url="https://api.example.com/v1/orders", status_code=status_code)
        if status_code
        else None
    )
    req = TroubleshootRequest(
        service_name="order-service",
        error_log=error_log,
        http_context=http_ctx,
    )
    result = ErrorClassifier.classify(req)
    assert result.category == expected_category


def test_sanitizer_redacts_tokens_and_keys():
    jwt = _build_fake_jwt({"exp": 1700000000, "iss": "auth.internal"})
    req = TroubleshootRequest(
        service_name="billing-api",
        error_log=(f"Failed call with Authorization: Bearer {jwt} and key sk-1234567890abcdefghij"),
        http_context=HTTPContext(
            url="https://billing.internal/charge?api_key=supersecret123",
            status_code=401,
            request_headers={"Authorization": f"Bearer {jwt}", "X-Custom": "safe-value"},
        ),
    )
    sanitized = sanitize_request_for_llm(req)
    serialized = json.dumps(sanitized)

    assert jwt not in serialized
    assert "supersecret123" not in serialized
    assert "sk-1234567890abcdefghij" not in serialized
    assert sanitized["http_context"]["request_headers"]["X-Custom"] == "safe-value"


def test_diagnostic_tools_jwt_expiry_and_rate_limits():
    expired_jwt = _build_fake_jwt(
        {"exp": 1600000000, "iss": "https://idp.example.com", "scope": "read"}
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
    assert rl_info["recommended_backoff_seconds"] == 23.0


def test_markdown_runbook_rag_retriever(tmp_path: Path):
    rb_file = tmp_path / "pg_pool.md"
    rb_file.write_text(
        "# Postgres Pool 500\n## Remediation\nRoute pods through pgbouncer-transaction:6432.\n",
        encoding="utf-8",
    )
    retriever = RunbookRetriever(runbook_dir=tmp_path)
    req = TroubleshootRequest(
        service_name="ledger-api",
        error_log="SQLAlchemy QueuePool limit reached; Postgres 500 error",
        http_context=HTTPContext(url="https://ledger.internal/tx", status_code=500),
    )
    toolkit = DiagnosticToolkit(req, retriever=retriever)
    rag_result = toolkit.execute(
        "search_internal_runbooks",
        '{"query": "Postgres QueuePool 500 pgbouncer"}',
    )

    assert len(rag_result["matches"]) == 1
    assert "pgbouncer-transaction:6432" in rag_result["matches"][0]["excerpt"]
    assert len(toolkit.retrieved_runbooks) == 1


def test_fingerprint_normalizes_dynamic_path_ids():
    req_a = TroubleshootRequest(
        service_name="orders",
        error_log="QueuePool limit reached on tx 998877",
        http_context=HTTPContext(url="https://api.shop.io/v1/orders/1042/items", status_code=500),
    )
    req_b = TroubleshootRequest(
        service_name="orders",
        error_log="QueuePool limit reached on tx 112233",
        http_context=HTTPContext(url="https://api.shop.io/v1/orders/88991/items", status_code=500),
    )
    fp_a = compute_incident_fingerprint(req_a, ErrorCategory.INTERNAL_SERVER_500)
    fp_b = compute_incident_fingerprint(req_b, ErrorCategory.INTERNAL_SERVER_500)
    assert fp_a == fp_b


def test_validator_blocks_unsafe_tls_bypass_and_sql_drop():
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


def test_troubleshoot_endpoint_rag_and_redis_deduplication():
    fake_kv: dict[str, str] = {}

    async def fake_get(k: str) -> str | None:
        return fake_kv.get(k)

    async def fake_set(k: str, v: str | int, ex: int = 300) -> bool:
        fake_kv[k] = str(v)
        return True

    async def fake_incr(k: str) -> int:
        val = int(fake_kv.get(k, "1")) + 1
        fake_kv[k] = str(val)
        return val

    async def fake_ttl(k: str) -> int:
        return 295

    mock_redis = SimpleNamespace(get=fake_get, set=fake_set, incr=fake_incr, ttl=fake_ttl)
    deduplicator = IncidentDeduplicator(redis_client=mock_redis, ttl_seconds=300)
    isolated_metrics = MetricsCollector(registry=CollectorRegistry())

    tool_call_msg = SimpleNamespace(
        content=None,
        tool_calls=[
            SimpleNamespace(
                id="call_rag_1",
                function=SimpleNamespace(
                    name="search_internal_runbooks",
                    arguments='{"query": "429 Retry-After rate limit"}',
                ),
            ),
            SimpleNamespace(
                id="call_rl_2",
                function=SimpleNamespace(name="analyze_rate_limit_headers", arguments="{}"),
            ),
        ],
        model_dump=lambda exclude_none=True: {
            "role": "assistant",
            "tool_calls": [
                {
                    "id": "call_rag_1",
                    "type": "function",
                    "function": {
                        "name": "search_internal_runbooks",
                        "arguments": '{"query": "429 Retry-After rate limit"}',
                    },
                },
                {
                    "id": "call_rl_2",
                    "type": "function",
                    "function": {"name": "analyze_rate_limit_headers", "arguments": "{}"},
                },
            ],
        },
    )
    valid_llm_json = json.dumps(
        {
            "root_cause": "Partner burst quota exhausted; Retry-After specifies 10s cooldown.",
            "confidence": 0.95,
            "steps": [
                {
                    "order": 1,
                    "action": "Pause retries for 11.5 seconds with full random jitter per runbook.",
                    "rationale": "Prevents synchronized retry storms against upstream token bucket.",
                    "command_or_snippet": "await asyncio.sleep(11.5)",
                }
            ],
            "verification_checks": ["Confirm rate_limit_429_total drops to zero over 5 minutes."],
        }
    )
    final_msg = SimpleNamespace(content=valid_llm_json, tool_calls=None)

    create_mock = AsyncMock(
        side_effect=[
            SimpleNamespace(choices=[SimpleNamespace(message=tool_call_msg)]),
            SimpleNamespace(choices=[SimpleNamespace(message=final_msg)]),
        ]
    )
    mock_openai = SimpleNamespace(
        chat=SimpleNamespace(completions=SimpleNamespace(create=create_mock))
    )

    shared_agent = TroubleshootingAgent(
        llm_client=mock_openai,  # type: ignore[arg-type]
        deduplicator=deduplicator,
        metrics=isolated_metrics,
    )
    app.dependency_overrides[get_agent] = lambda: shared_agent
    app.dependency_overrides[get_api_key_guard] = lambda: APIKeyGuard(api_keys=[])
    app.dependency_overrides[get_rate_limiter] = lambda: InboundRateLimiter(
        max_requests=100, window_seconds=60, redis_url=""
    )
    client = TestClient(app)

    payload: dict = {
        "service_name": "checkout-api",
        "environment": "prod",
        "http_context": {
            "method": "GET",
            "url": "https://api.partner.com/v1/orders/5512",
            "status_code": 429,
            "response_headers": {"Retry-After": "10", "X-RateLimit-Remaining": "0"},
        },
    }

    resp_1 = client.post("/api/v1/troubleshoot", json=payload)
    assert resp_1.status_code == 200
    body_1 = resp_1.json()
    assert body_1["deduplication"]["is_duplicate"] is False
    assert body_1["deduplication"]["backend"] == "redis"
    assert len(body_1["retrieved_runbooks"]) >= 1
    assert create_mock.call_count == 2

    payload["http_context"]["url"] = "https://api.partner.com/v1/orders/9981"
    resp_2 = client.post("/api/v1/troubleshoot", json=payload)
    app.dependency_overrides.clear()

    assert resp_2.status_code == 200
    body_2 = resp_2.json()
    assert body_2["deduplication"]["is_duplicate"] is True
    assert body_2["deduplication"]["occurrence_count"] == 2
    assert body_2["incident_id"] == body_1["incident_id"]
    assert create_mock.call_count == 2


def test_slack_pagerduty_alerting_and_prometheus_metrics():
    captured_webhooks: list[tuple[str, dict]] = []

    def webhook_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured_webhooks.append((str(request.url), body))
        if "pagerduty.com" in str(request.url):
            return httpx.Response(202, json={"status": "success", "message": "Event processed"})
        return httpx.Response(200, text="ok")

    mock_http = httpx.AsyncClient(transport=httpx.MockTransport(webhook_handler))
    isolated_metrics = MetricsCollector(registry=CollectorRegistry())
    notifier = IncidentNotifier(
        slack_webhook_url="https://hooks.slack.com/services/T000/B000/XXXX",
        pagerduty_routing_key="pd-integration-key-12345",
        min_severity=Severity.HIGH,
        http_client=mock_http,
        metrics=isolated_metrics,
    )
    deduplicator = IncidentDeduplicator(redis_url="", ttl_seconds=300)
    agent = TroubleshootingAgent(
        llm_client=None,
        deduplicator=deduplicator,
        notifier=notifier,
        metrics=isolated_metrics,
    )

    app.dependency_overrides[get_agent] = lambda: agent
    app.dependency_overrides[get_metrics] = lambda: isolated_metrics
    app.dependency_overrides[get_api_key_guard] = lambda: APIKeyGuard(api_keys=[])
    app.dependency_overrides[get_rate_limiter] = lambda: InboundRateLimiter(
        max_requests=100, window_seconds=60, redis_url=""
    )
    client = TestClient(app)

    low_prio_resp = client.post(
        "/api/v1/troubleshoot",
        json={
            "service_name": "search-api",
            "environment": "prod",
            "http_context": {"method": "GET", "url": "https://api.search.io/q", "status_code": 429},
        },
    )
    assert low_prio_resp.status_code == 200
    assert low_prio_resp.json()["notifications"]["suppressed_reason"] == "below_severity_threshold"
    assert len(captured_webhooks) == 0

    crit_payload: dict = {
        "service_name": "ledger-core",
        "environment": "prod",
        "error_log": "QueuePool limit of size 10 overflow 5 reached on tx 1001",
        "http_context": {
            "method": "POST",
            "url": "https://ledger.internal/v1/transfers/1001?api_key=secret999",
            "status_code": 500,
        },
    }
    crit_resp_1 = client.post("/api/v1/troubleshoot", json=crit_payload)
    assert crit_resp_1.status_code == 200
    crit_body_1 = crit_resp_1.json()
    assert crit_body_1["notifications"]["triggered"] is True
    assert len(captured_webhooks) == 2

    slack_call = next(b for u, b in captured_webhooks if "slack.com" in u)
    pd_call = next(b for u, b in captured_webhooks if "pagerduty.com" in u)
    assert "blocks" in slack_call
    assert pd_call["event_action"] == "trigger"
    assert pd_call["dedup_key"] == crit_body_1["deduplication"]["fingerprint"]
    assert pd_call["payload"]["severity"] == "critical"
    assert "secret999" not in json.dumps(pd_call)

    crit_payload["http_context"]["url"] = (
        "https://ledger.internal/v1/transfers/2002?api_key=secret999"
    )
    crit_resp_2 = client.post("/api/v1/troubleshoot", json=crit_payload)
    assert crit_resp_2.status_code == 200
    assert crit_resp_2.json()["notifications"]["triggered"] is False
    assert crit_resp_2.json()["notifications"]["suppressed_reason"] == "duplicate_incident"
    assert len(captured_webhooks) == 2

    metrics_resp = client.get("/metrics")
    app.dependency_overrides.clear()

    assert metrics_resp.status_code == 200
    metrics_text = metrics_resp.text
    assert 'agent_incidents_classified_total{category="INTERNAL_SERVER_500"' in metrics_text
    assert 'agent_alert_notifications_total{channel="slack",outcome="sent"} 1.0' in metrics_text
    assert 'agent_alert_notifications_total{channel="pagerduty",outcome="sent"} 1.0' in metrics_text


def test_api_key_authentication_and_inbound_rate_limiting():
    isolated_metrics = MetricsCollector(registry=CollectorRegistry())
    guard = APIKeyGuard(api_keys=["valid-prod-key-123"])
    limiter = InboundRateLimiter(max_requests=2, window_seconds=60, redis_url="")

    app.dependency_overrides[get_metrics] = lambda: isolated_metrics
    app.dependency_overrides[get_api_key_guard] = lambda: guard
    app.dependency_overrides[get_rate_limiter] = lambda: limiter
    client = TestClient(app)

    sample_req = {
        "service_name": "auth-gateway",
        "environment": "prod",
        "http_context": {"method": "GET", "url": "https://api.internal/me", "status_code": 401},
    }

    assert client.get("/health").status_code == 200
    assert client.get("/metrics").status_code == 200

    missing_resp = client.post("/api/v1/classify", json=sample_req)
    assert missing_resp.status_code == 401
    assert missing_resp.headers["WWW-Authenticate"] == "ApiKey"

    invalid_resp = client.post(
        "/api/v1/classify",
        json=sample_req,
        headers={"X-API-Key": "wrong-key"},
    )
    assert invalid_resp.status_code == 403

    ok_1 = client.post(
        "/api/v1/classify",
        json=sample_req,
        headers={"X-API-Key": "valid-prod-key-123"},
    )
    assert ok_1.status_code == 200
    assert ok_1.headers["X-RateLimit-Limit"] == "2"
    assert ok_1.headers["X-RateLimit-Remaining"] == "1"

    ok_2 = client.post(
        "/api/v1/classify",
        json=sample_req,
        headers={"X-API-Key": "valid-prod-key-123"},
    )
    assert ok_2.status_code == 200
    assert ok_2.headers["X-RateLimit-Remaining"] == "0"

    throttled = client.post(
        "/api/v1/classify",
        json=sample_req,
        headers={"X-API-Key": "valid-prod-key-123"},
    )
    assert throttled.status_code == 429
    assert int(throttled.headers["Retry-After"]) >= 1

    metrics_body = client.get("/metrics").text
    app.dependency_overrides.clear()

    assert 'agent_auth_failures_total{reason="missing_key"} 1.0' in metrics_body
    assert 'agent_auth_failures_total{reason="invalid_key"} 1.0' in metrics_body
    assert 'agent_inbound_rate_limit_exceeded_total{route="/api/v1/classify"} 1.0' in metrics_body


def test_grafana_dashboard_json_is_valid():
    dashboard_path = (
        Path(__file__).resolve().parent.parent
        / "monitoring"
        / "grafana"
        / "dashboards"
        / "agent-observability.json"
    )
    data = json.loads(dashboard_path.read_text(encoding="utf-8"))
    assert data["uid"] == "api-troubleshooting-agent-v1"
    assert len(data["panels"]) == 8
    for panel in data["panels"]:
        assert panel["datasource"]["uid"] == "prometheus"
