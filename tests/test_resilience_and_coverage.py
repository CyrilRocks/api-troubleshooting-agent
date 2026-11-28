import asyncio
import base64
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient
from prometheus_client import CollectorRegistry
from pydantic import ValidationError

from app.agent import TroubleshootingAgent
from app.classifier import ErrorClassifier
from app.dedup import IncidentDeduplicator
from app.main import app, get_agent, get_api_key_guard, get_rate_limiter
from app.metrics import MetricsCollector
from app.notifier import IncidentNotifier
from app.schemas import ErrorCategory, HTTPContext, TroubleshootRequest
from app.security import APIKeyGuard, InboundRateLimiter
from app.tools import DiagnosticToolkit


def _make_jwt(exp: int) -> str:
    hdr = base64.urlsafe_b64encode(b'{"alg":"HS256"}').decode().rstrip("=")
    raw_claims = json.dumps({"exp": exp, "iss": "idp"}).encode()
    pld = base64.urlsafe_b64encode(raw_claims).decode().rstrip("=")
    return f"{hdr}.{pld}.rawSecretSignatureXYZ"


def test_credentials_scrubbed_before_external_llm_wire_call():
    raw_jwt = _make_jwt(1600000000)
    raw_api_key = "sk-projLiveSecretKey1234567890"
    raw_url_secret = "queryTokenSecret999"

    tool_msg = SimpleNamespace(
        content=None,
        tool_calls=[
            SimpleNamespace(
                id="call_auth_1",
                function=SimpleNamespace(name="inspect_auth_context", arguments="{}"),
            )
        ],
        model_dump=lambda exclude_none=True: {
            "role": "assistant",
            "tool_calls": [
                {
                    "id": "call_auth_1",
                    "type": "function",
                    "function": {"name": "inspect_auth_context", "arguments": "{}"},
                }
            ],
        },
    )
    final_msg = SimpleNamespace(
        content=json.dumps(
            {
                "root_cause": "JWT access token expired according to exp claim.",
                "confidence": 0.96,
                "steps": [
                    {
                        "order": 1,
                        "action": "Refresh Bearer token via OIDC token endpoint before retrying.",
                        "rationale": "Token exp timestamp is in the past.",
                    }
                ],
                "verification_checks": ["Confirm refreshed token returns HTTP 200."],
            }
        ),
        tool_calls=None,
    )

    create_mock = AsyncMock(
        side_effect=[
            SimpleNamespace(choices=[SimpleNamespace(message=tool_msg)]),
            SimpleNamespace(choices=[SimpleNamespace(message=final_msg)]),
        ]
    )
    mock_openai = SimpleNamespace(
        chat=SimpleNamespace(completions=SimpleNamespace(create=create_mock))
    )

    metrics = MetricsCollector(registry=CollectorRegistry())
    agent = TroubleshootingAgent(
        llm_client=mock_openai,  # type: ignore[arg-type]
        deduplicator=IncidentDeduplicator(redis_url=""),
        notifier=IncidentNotifier(
            slack_webhook_url="",
            pagerduty_routing_key="",
            metrics=metrics,
        ),
        metrics=metrics,
    )

    req = TroubleshootRequest(
        service_name="auth-edge",
        environment="prod",
        error_log=f"401 on Bearer {raw_jwt} with {raw_api_key}",
        http_context=HTTPContext(
            url=f"https://auth.internal/v1/verify?api_key={raw_url_secret}",
            status_code=401,
            request_headers={"Authorization": f"Bearer {raw_jwt}", "X-API-Key": raw_api_key},
        ),
    )

    asyncio.run(agent.analyze(req))
    assert create_mock.await_count == 2

    for call in create_mock.await_args_list:
        wire_dump = json.dumps(call.kwargs["messages"])
        assert raw_jwt not in wire_dump
        assert "rawSecretSignatureXYZ" not in wire_dump
        assert raw_api_key not in wire_dump
        assert raw_url_secret not in wire_dump

    second_turn_wire = json.dumps(create_mock.await_args_list[1].kwargs["messages"])
    assert "jwt_claims_summary" in second_turn_wire
    tool_reply = create_mock.await_args_list[1].kwargs["messages"][-1]["content"]
    assert '"is_expired": true' in tool_reply


def test_llm_self_correction_retry_and_llm_exception_fallback():
    unsafe_json = json.dumps(
        {
            "root_cause": "TLS handshake failed on internal gateway.",
            "confidence": 0.7,
            "steps": [
                {
                    "order": 1,
                    "action": "Bypass SSL verification temporarily.",
                    "rationale": "Ignores expired cert.",
                    "command_or_snippet": "httpx.get(url, verify=False)",
                }
            ],
            "verification_checks": ["Check HTTP 200."],
        }
    )
    corrected_json = json.dumps(
        {
            "root_cause": "Expired upstream TLS certificate in gateway trust store.",
            "confidence": 0.91,
            "steps": [
                {
                    "order": 1,
                    "action": "Rotate expired upstream certificate and reload trust bundle.",
                    "rationale": "Restores valid TLS chain without disabling verification.",
                }
            ],
            "verification_checks": ["Verify TLS handshake succeeds with strict CA check."],
        }
    )

    msg_unsafe = SimpleNamespace(content=unsafe_json, tool_calls=None)
    msg_safe = SimpleNamespace(content=corrected_json, tool_calls=None)
    retry_mock = AsyncMock(
        side_effect=[
            SimpleNamespace(choices=[SimpleNamespace(message=msg_unsafe)]),
            SimpleNamespace(choices=[SimpleNamespace(message=msg_safe)]),
        ]
    )
    mock_retry_client = SimpleNamespace(
        chat=SimpleNamespace(completions=SimpleNamespace(create=retry_mock))
    )

    metrics = MetricsCollector(registry=CollectorRegistry())
    agent_retry = TroubleshootingAgent(
        llm_client=mock_retry_client,  # type: ignore[arg-type]
        deduplicator=IncidentDeduplicator(redis_url=""),
        notifier=IncidentNotifier(
            slack_webhook_url="",
            pagerduty_routing_key="",
            metrics=metrics,
        ),
        metrics=metrics,
    )
    req = TroubleshootRequest(
        service_name="gateway",
        error_log="CERTIFICATE_VERIFY_FAILED on upstream handshake",
    )
    resp_corrected = asyncio.run(agent_retry.analyze(req))
    assert resp_corrected.validation.is_valid is True
    assert resp_corrected.validation.status == "CORRECTED_ON_RETRY"

    crash_mock = AsyncMock(side_effect=RuntimeError("OpenAI upstream 503"))
    mock_crash_client = SimpleNamespace(
        chat=SimpleNamespace(completions=SimpleNamespace(create=crash_mock))
    )
    agent_crash = TroubleshootingAgent(
        llm_client=mock_crash_client,  # type: ignore[arg-type]
        deduplicator=IncidentDeduplicator(redis_url=""),
        notifier=IncidentNotifier(
            slack_webhook_url="",
            pagerduty_routing_key="",
            metrics=metrics,
        ),
        metrics=metrics,
    )
    resp_fallback = asyncio.run(agent_crash.analyze(req))
    assert resp_fallback.validation.is_valid is False
    assert resp_fallback.validation.status == "FALLBACK_APPLIED"
    assert "RuntimeError" in resp_fallback.validation.violations[0]


def test_simultaneous_requests_single_flight_deduplication():
    kv: dict[str, str] = {}

    async def fake_get(k: str) -> str | None:
        return kv.get(k)

    async def fake_set(k: str, v: str | int, ex: int = 300) -> bool:
        kv[k] = str(v)
        return True

    async def fake_incr(k: str) -> int:
        nxt = int(kv.get(k, "1")) + 1
        kv[k] = str(nxt)
        return nxt

    async def fake_ttl(k: str) -> int:
        return 299

    async def slow_llm_create(**kwargs):  # type: ignore[no-untyped-def]
        await asyncio.sleep(0.03)
        payload = json.dumps(
            {
                "root_cause": "Database connection pool exhausted under burst load.",
                "confidence": 0.92,
                "steps": [
                    {
                        "order": 1,
                        "action": "Route database connections through PgBouncer pooler.",
                        "rationale": "Caps active backend connections below max_connections.",
                    }
                ],
                "verification_checks": ["Check pg_stat_activity active count."],
            }
        )
        msg = SimpleNamespace(content=payload, tool_calls=None)
        return SimpleNamespace(choices=[SimpleNamespace(message=msg)])

    llm_spy = AsyncMock(side_effect=slow_llm_create)
    mock_slow_client = SimpleNamespace(
        chat=SimpleNamespace(completions=SimpleNamespace(create=llm_spy))
    )
    metrics = MetricsCollector(registry=CollectorRegistry())
    agent = TroubleshootingAgent(
        llm_client=mock_slow_client,  # type: ignore[arg-type]
        deduplicator=IncidentDeduplicator(
            redis_client=SimpleNamespace(get=fake_get, set=fake_set, incr=fake_incr, ttl=fake_ttl)
        ),
        notifier=IncidentNotifier(
            slack_webhook_url="",
            pagerduty_routing_key="",
            metrics=metrics,
        ),
        metrics=metrics,
    )

    async def run_burst() -> list:
        reqs = [
            TroubleshootRequest(
                service_name="orders-api",
                environment="prod",
                error_log=f"QueuePool limit reached on tx {1000 + i}",
                http_context=HTTPContext(
                    method="POST",
                    url=f"https://orders.internal/v1/orders/{5000 + i}",
                    status_code=500,
                ),
            )
            for i in range(10)
        ]
        return list(await asyncio.gather(*(agent.analyze(r) for r in reqs)))

    results = asyncio.run(run_burst())
    assert llm_spy.await_count == 1
    assert sum(not r.deduplication.is_duplicate for r in results) == 1
    assert sum(r.deduplication.is_duplicate for r in results) == 9
    assert sorted(r.deduplication.occurrence_count for r in results) == list(range(1, 11))


def test_redis_outage_fails_open_to_in_memory_store():
    async def broken_op(*args, **kwargs):  # type: ignore[no-untyped-def]
        raise ConnectionError("Redis connection refused")

    broken_redis = SimpleNamespace(
        get=broken_op,
        set=broken_op,
        incr=broken_op,
        ttl=broken_op,
        expire=broken_op,
    )
    metrics = MetricsCollector(registry=CollectorRegistry())
    agent = TroubleshootingAgent(
        llm_client=None,
        deduplicator=IncidentDeduplicator(redis_client=broken_redis),
        notifier=IncidentNotifier(
            slack_webhook_url="",
            pagerduty_routing_key="",
            metrics=metrics,
        ),
        metrics=metrics,
    )
    limiter = InboundRateLimiter(max_requests=5, window_seconds=60, redis_client=broken_redis)

    app.dependency_overrides[get_agent] = lambda: agent
    app.dependency_overrides[get_api_key_guard] = lambda: APIKeyGuard(api_keys=[])
    app.dependency_overrides[get_rate_limiter] = lambda: limiter

    with TestClient(app) as client:
        payload = {
            "service_name": "catalog",
            "environment": "prod",
            "http_context": {
                "method": "GET",
                "url": "https://catalog.internal/items/1",
                "status_code": 503,
            },
        }
        r1 = client.post("/api/v1/troubleshoot", json=payload)
        r2 = client.post("/api/v1/troubleshoot", json=payload)
        runbooks_resp = client.get("/api/v1/runbooks")

    app.dependency_overrides.clear()

    assert r1.status_code == 200
    assert r1.json()["deduplication"]["backend"] == "memory"
    assert r2.json()["deduplication"]["is_duplicate"] is True
    assert r1.headers["X-RateLimit-Remaining"] == "4"
    assert runbooks_resp.status_code == 200
    assert runbooks_resp.json()["count"] == 8


def test_latency_tool_schema_guard_and_unknown_category():
    with pytest.raises(ValidationError):
        TroubleshootRequest(service_name="empty-check")

    unknown = ErrorClassifier.classify(
        TroubleshootRequest(service_name="mystery", error_log="Unrecognized custom worker state")
    )
    assert unknown.category == ErrorCategory.UNKNOWN

    req = TroubleshootRequest(
        service_name="reports",
        http_context=HTTPContext(
            method="POST",
            url="https://reports.internal/run",
            status_code=504,
            elapsed_ms=29600,
            client_timeout_ms=30000,
            response_body='{"error": "deadline_exceeded", "request_id": "req_99"}',
        ),
    )
    tk = DiagnosticToolkit(req)
    lat = tk.execute("analyze_latency_and_timeouts", {"unused": True})
    sig = tk.execute("extract_error_signatures")
    bad = tk.execute("nonexistent_tool")

    assert lat["latency_data_available"] is True
    assert lat["non_idempotent_method_risk"] is True
    assert len(lat["findings"]) == 2
    assert sig["structured_error_fields"]["error"] == "deadline_exceeded"
    assert "error" in bad


def test_gemini_env_autoconfig_and_tool_schema_compatibility(monkeypatch):
    from app.agent import GEMINI_OPENAI_BASE_URL
    from app.tools import TOOL_DEFINITIONS

    for tool_def in TOOL_DEFINITIONS:
        params = tool_def["function"]["parameters"]
        assert len(params["properties"]) >= 1

    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("LLM_MODEL", raising=False)
    monkeypatch.delenv("LLM_BASE_URL", raising=False)
    monkeypatch.setenv("GEMINI_API_KEY", "AIzaFakeGeminiKeyForTestOnly123456")

    gemini_agent = TroubleshootingAgent(
        deduplicator=IncidentDeduplicator(redis_url=""),
        notifier=IncidentNotifier(
            slack_webhook_url="",
            pagerduty_routing_key="",
            metrics=MetricsCollector(registry=CollectorRegistry()),
        ),
        metrics=MetricsCollector(registry=CollectorRegistry()),
    )
    assert gemini_agent.client is not None
    assert gemini_agent.model == "gemini-3.8-flash"
    assert str(gemini_agent.client.base_url) == GEMINI_OPENAI_BASE_URL
