"""FastAPI REST endpoints, lifespan management, and correlation-ID middleware."""

import uuid
from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import Depends, FastAPI, Request, Response

from app.agent import TroubleshootingAgent
from app.classifier import ErrorClassifier
from app.schemas import (
    ClassificationResult,
    TroubleshootRequest,
    TroubleshootResponse,
)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Initialize the TroubleshootingAgent once at startup and tear down on shutdown."""
    app.state.agent = TroubleshootingAgent()
    yield


app = FastAPI(
    title="AI-Powered API Troubleshooting Agent",
    version="1.0.0",
    description=(
        "Classifies API errors, runs structured diagnostics, "
        "and validates AI-generated remediation recommendations."
    ),
    lifespan=lifespan,
)


@app.middleware("http")
async def attach_correlation_id(request: Request, call_next) -> Response:  # type: ignore[no-untyped-def]
    """Attach or propagate X-Request-ID for distributed tracing."""
    request_id = request.headers.get("X-Request-ID", str(uuid.uuid4()))
    response: Response = await call_next(request)
    response.headers["X-Request-ID"] = request_id
    return response


def get_agent(request: Request) -> TroubleshootingAgent:
    """FastAPI dependency that retrieves the shared agent from app state."""
    return request.app.state.agent  # type: ignore[no-any-return]


# ── Health Probe ──
@app.get("/health", tags=["System"])
async def health_check() -> dict[str, str]:
    """Liveness / readiness health check endpoint."""
    return {"status": "healthy", "service": "api-troubleshooting-agent"}


# ── Fast Deterministic Classification ──
@app.post("/api/v1/classify", response_model=ClassificationResult, tags=["Diagnostics"])
async def classify_error(payload: TroubleshootRequest) -> ClassificationResult:
    """Fast deterministic classification endpoint without LLM latency."""
    return ErrorClassifier.classify(payload)


# ── Full AI-Powered Troubleshooting ──
@app.post("/api/v1/troubleshoot", response_model=TroubleshootResponse, tags=["Diagnostics"])
async def troubleshoot_incident(
    payload: TroubleshootRequest,
    agent: TroubleshootingAgent = Depends(get_agent),
) -> TroubleshootResponse:
    """Full AI-powered root-cause analysis with diagnostic tool execution and output validation."""
    return await agent.analyze(payload)
