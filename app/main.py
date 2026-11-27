import time
import uuid
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator

from fastapi import APIRouter, Depends, FastAPI, Request, Response, Security

from app.agent import TroubleshootingAgent
from app.classifier import ErrorClassifier
from app.dedup import IncidentDeduplicator
from app.metrics import DEFAULT_METRICS, MetricsCollector
from app.notifier import IncidentNotifier
from app.rag import RunbookRetriever
from app.schemas import (
    ClassificationResult,
    TroubleshootRequest,
    TroubleshootResponse,
)
from app.security import API_KEY_HEADER, APIKeyGuard, InboundRateLimiter


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    metrics = DEFAULT_METRICS
    retriever = RunbookRetriever()
    metrics.indexed_runbook_sections.set(len(retriever.chunks))

    deduplicator = IncidentDeduplicator()
    notifier = IncidentNotifier(metrics=metrics)
    api_key_guard = APIKeyGuard()
    rate_limiter = InboundRateLimiter()

    app.state.metrics = metrics
    app.state.retriever = retriever
    app.state.deduplicator = deduplicator
    app.state.notifier = notifier
    app.state.api_key_guard = api_key_guard
    app.state.rate_limiter = rate_limiter
    app.state.agent = TroubleshootingAgent(
        retriever=retriever,
        deduplicator=deduplicator,
        notifier=notifier,
        metrics=metrics,
    )

    yield

    await rate_limiter.close()
    await notifier.close()
    await deduplicator.close()


app = FastAPI(
    title="AI-Powered API Troubleshooting Agent",
    version="1.3.0",
    description=(
        "Production-oriented prototype for API diagnostics with RAG runbooks, Redis dedup, "
        "Prometheus/Grafana observability, Slack/PagerDuty alerting, and X-API-Key security."
    ),
    lifespan=lifespan,
)


@app.middleware("http")
async def observability_middleware(request: Request, call_next) -> Response:  # type: ignore[no-untyped-def]
    request_id = request.headers.get("X-Request-ID", str(uuid.uuid4()))
    start = time.perf_counter()
    response: Response = await call_next(request)
    elapsed = time.perf_counter() - start
    response.headers["X-Request-ID"] = request_id

    if request.url.path != "/metrics":
        metrics: MetricsCollector = getattr(request.app.state, "metrics", DEFAULT_METRICS)
        route_obj = request.scope.get("route")
        route_template = getattr(route_obj, "path", request.url.path)

        metrics.http_requests_total.labels(
            method=request.method,
            route=route_template,
            status_code=str(response.status_code),
        ).inc()
        metrics.http_request_duration_seconds.labels(
            method=request.method,
            route=route_template,
        ).observe(elapsed)

    return response


def get_agent(request: Request) -> TroubleshootingAgent:
    if not hasattr(request.app.state, "agent"):
        request.app.state.agent = TroubleshootingAgent()
    return request.app.state.agent  # type: ignore[no-any-return]


def get_metrics(request: Request) -> MetricsCollector:
    if not hasattr(request.app.state, "metrics"):
        request.app.state.metrics = DEFAULT_METRICS
    return request.app.state.metrics  # type: ignore[no-any-return]


def get_api_key_guard(request: Request) -> APIKeyGuard:
    if not hasattr(request.app.state, "api_key_guard"):
        request.app.state.api_key_guard = APIKeyGuard()
    return request.app.state.api_key_guard  # type: ignore[no-any-return]


def get_rate_limiter(request: Request) -> InboundRateLimiter:
    if not hasattr(request.app.state, "rate_limiter"):
        request.app.state.rate_limiter = InboundRateLimiter()
    return request.app.state.rate_limiter  # type: ignore[no-any-return]


async def enforce_inbound_security(
    request: Request,
    response: Response,
    api_key: str | None = Security(API_KEY_HEADER),
    guard: APIKeyGuard = Depends(get_api_key_guard),
    limiter: InboundRateLimiter = Depends(get_rate_limiter),
    metrics: MetricsCollector = Depends(get_metrics),
) -> str:
    caller_id = guard.authenticate(request=request, api_key=api_key, metrics=metrics)
    await limiter.check_or_raise(
        request=request,
        response=response,
        caller_id=caller_id,
        metrics=metrics,
    )
    return caller_id


@app.get("/", tags=["System"])
async def root() -> dict[str, Any]:
    return {
        "service": "AI-Powered API Troubleshooting Agent",
        "version": "1.3.0",
        "status": "running",
        "docs_url": "/docs",
        "health_url": "/health",
        "metrics_url": "/metrics",
        "endpoints": [
            "GET /api/v1/runbooks",
            "POST /api/v1/classify",
            "POST /api/v1/troubleshoot",
        ],
    }


@app.get("/health", tags=["System"])
async def health_check(request: Request) -> dict[str, Any]:
    retriever: RunbookRetriever | None = getattr(request.app.state, "retriever", None)
    chunks = len(retriever.chunks) if retriever else 0
    return {
        "status": "healthy",
        "service": "api-troubleshooting-agent",
        "indexed_runbook_sections": chunks,
    }


@app.get("/metrics", tags=["System"], include_in_schema=False)
async def prometheus_metrics(metrics: MetricsCollector = Depends(get_metrics)) -> Response:
    payload, content_type = metrics.render_latest()
    return Response(content=payload, media_type=content_type)


v1_router = APIRouter(
    prefix="/api/v1",
    tags=["Diagnostics"],
    dependencies=[Depends(enforce_inbound_security)],
)


@v1_router.get("/runbooks")
async def list_indexed_runbooks(request: Request) -> dict[str, Any]:
    """Lists all indexed Markdown runbook sections available to the RAG tool."""
    retriever: RunbookRetriever = getattr(request.app.state, "retriever", RunbookRetriever())
    return {"count": len(retriever.chunks), "sections": retriever.list_sources()}


@v1_router.post("/classify", response_model=ClassificationResult)
async def classify_error(payload: TroubleshootRequest) -> ClassificationResult:
    """Fast deterministic classification endpoint without LLM latency."""
    return ErrorClassifier.classify(payload)


@v1_router.post("/troubleshoot", response_model=TroubleshootResponse)
async def troubleshoot_incident(
    payload: TroubleshootRequest,
    agent: TroubleshootingAgent = Depends(get_agent),
) -> TroubleshootResponse:
    """Full AI root-cause analysis with RAG, Redis dedup, validation, and webhook alerting."""
    return await agent.analyze(payload)


app.include_router(v1_router)
