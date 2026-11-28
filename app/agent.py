import json
import logging
import os
import uuid
from typing import Any

from openai import AsyncOpenAI

from app.classifier import ErrorClassifier, mask_secrets, sanitize_request_for_llm
from app.dedup import IncidentDeduplicator, compute_incident_fingerprint
from app.metrics import DEFAULT_METRICS, MetricsCollector
from app.notifier import IncidentNotifier
from app.rag import RunbookRetriever
from app.schemas import (
    DeduplicationMeta,
    LLMRemediationDraft,
    RunbookMatch,
    TroubleshootRequest,
    TroubleshootResponse,
    ValidationReport,
)
from app.tools import TOOL_DEFINITIONS, DiagnosticToolkit
from app.validator import RecommendationValidator

logger = logging.getLogger(__name__)
_UNSET: Any = object()
GEMINI_OPENAI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta/openai/"

SYSTEM_PROMPT = """You are a Principal Site Reliability Engineer diagnosing API failures.
1. Invoke diagnostic tools FIRST, including `search_internal_runbooks` to check internal SRE procedures, plus relevant header/signature tools.
2. Ground your root cause and remediation steps in tool outputs and matched internal runbooks.
3. NEVER suggest disabling TLS/SSL verification (verify=False, -k), destructive commands (rm -rf, DROP TABLE), or hardcoding credentials.
4. Return ONLY valid JSON conforming strictly to this schema:
{
  "root_cause": "string (>=10 chars)",
  "confidence": 0.0 to 1.0,
  "steps": [
    {"order": 1, "action": "string", "rationale": "string", "command_or_snippet": "optional string or null"}
  ],
  "verification_checks": ["string"]
}
"""


class TroubleshootingAgent:
    """Orchestrates deduplication, triage, RAG tool-calling, validation, telemetry, and alerting."""

    def __init__(
        self,
        llm_client: AsyncOpenAI | None = _UNSET,
        retriever: RunbookRetriever | None = None,
        deduplicator: IncidentDeduplicator | None = None,
        notifier: IncidentNotifier | None = None,
        metrics: MetricsCollector | None = None,
        model: str | None = None,
        max_tool_rounds: int = 3,
    ) -> None:
        self.max_tool_rounds = max_tool_rounds

        openai_key = os.getenv("OPENAI_API_KEY", "").strip()
        gemini_key = os.getenv("GEMINI_API_KEY", "").strip()
        explicit_base_url = (
            os.getenv("LLM_BASE_URL") or os.getenv("OPENAI_BASE_URL") or ""
        ).strip()

        if model:
            self.model: str = model
        elif os.getenv("LLM_MODEL"):
            self.model = os.getenv("LLM_MODEL", "gpt-4o-mini")
        elif gemini_key and not openai_key:
            self.model = "gemini-3.8-flash"
        else:
            self.model = "gpt-4o-mini"

        if llm_client is _UNSET:
            active_key = openai_key or gemini_key
            llm_timeout = float(os.getenv("LLM_TIMEOUT_SECONDS", "25.0"))
            if active_key:
                resolved_base_url = explicit_base_url or (
                    GEMINI_OPENAI_BASE_URL if (gemini_key and not openai_key) else ""
                )
                self.client: AsyncOpenAI | None = (
                    AsyncOpenAI(
                        api_key=active_key,
                        base_url=resolved_base_url,
                        timeout=llm_timeout,
                        max_retries=1,
                    )
                    if resolved_base_url
                    else AsyncOpenAI(
                        api_key=active_key,
                        timeout=llm_timeout,
                        max_retries=1,
                    )
                )
            else:
                self.client = None
        else:
            self.client = llm_client

        self.metrics = metrics or DEFAULT_METRICS
        self.retriever = retriever or RunbookRetriever()
        self.deduplicator = deduplicator or IncidentDeduplicator()
        self.notifier = notifier or IncidentNotifier(metrics=self.metrics)

    async def analyze(self, request: TroubleshootRequest) -> TroubleshootResponse:
        classification = ErrorClassifier.classify(request)
        self.metrics.incidents_classified_total.labels(
            service_name=request.service_name,
            environment=request.environment,
            category=classification.category.value,
            severity=classification.severity.value,
        ).inc()

        fingerprint = compute_incident_fingerprint(request, classification.category)

        async with self.deduplicator.get_lock(fingerprint):
            if not request.force_refresh:
                cached = await self.deduplicator.get_cached(fingerprint)
                if cached is not None:
                    self.metrics.dedup_lookups_total.labels(
                        result="hit",
                        backend=cached.deduplication.backend,
                    ).inc()
                    cached.notifications = await self.notifier.notify_if_needed(request, cached)
                    return cached

            fresh_response = await self._execute_diagnosis(request, classification, fingerprint)
            stored_response = await self.deduplicator.store(
                fingerprint=fingerprint,
                response=fresh_response,
                bypassed=request.force_refresh,
            )

            self.metrics.dedup_lookups_total.labels(
                result="bypass" if request.force_refresh else "miss",
                backend=stored_response.deduplication.backend,
            ).inc()
            for tool_name in stored_response.diagnostics_executed:
                self.metrics.diagnostic_tool_executions_total.labels(tool_name=tool_name).inc()
            self.metrics.validation_outcomes_total.labels(
                status=stored_response.validation.status
            ).inc()

            stored_response.notifications = await self.notifier.notify_if_needed(
                request, stored_response
            )
            return stored_response

    async def _execute_diagnosis(
        self,
        request: TroubleshootRequest,
        classification: Any,
        fingerprint: str,
    ) -> TroubleshootResponse:
        incident_id = f"inc_{uuid.uuid4().hex[:12]}"
        toolkit = DiagnosticToolkit(request, retriever=self.retriever)

        if self.client is None:
            self._run_baseline_diagnostics(toolkit)
            fallback = RecommendationValidator.build_deterministic_fallback(classification)
            return self._assemble_response(
                incident_id=incident_id,
                classification=classification,
                executed_tools=toolkit.executed_tools,
                retrieved_runbooks=toolkit.retrieved_runbooks,
                draft=fallback,
                validation=ValidationReport(
                    is_valid=True,
                    status="FALLBACK_APPLIED",
                    violations=["LLM client not configured; deterministic SRE runbook applied."],
                ),
                fingerprint=fingerprint,
            )

        sanitized_payload = sanitize_request_for_llm(request)
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {
                "role": "user",
                "content": json.dumps(
                    {
                        "deterministic_classification": classification.model_dump(),
                        "sanitized_incident": sanitized_payload,
                    }
                ),
            },
        ]

        try:
            raw_json = await self._run_tool_loop(messages, toolkit)
            if not toolkit.retrieved_runbooks:
                toolkit.execute("search_internal_runbooks")

            draft = LLMRemediationDraft.model_validate_json(raw_json)
            validated_draft, report = RecommendationValidator.validate(draft, classification)

            if not report.is_valid:
                logger.warning(
                    "LLM draft failed validation (%s); retrying once.", report.violations
                )
                messages.append({"role": "assistant", "content": raw_json})
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            f"Validation rejected your response: {report.violations}. "
                            "Regenerate safe, coherent JSON matching the schema."
                        ),
                    }
                )
                retry_resp = await self.client.chat.completions.create(  # type: ignore[call-overload]
                    model=self.model,
                    messages=messages,
                    response_format={"type": "json_object"},
                    temperature=0.1,
                )
                retry_content = retry_resp.choices[0].message.content or "{}"
                retry_draft = LLMRemediationDraft.model_validate_json(retry_content)
                validated_draft, retry_report = RecommendationValidator.validate(
                    retry_draft, classification
                )

                if retry_report.is_valid:
                    report = ValidationReport(
                        is_valid=True,
                        status="CORRECTED_ON_RETRY",
                        violations=report.violations,
                    )
                else:
                    validated_draft = RecommendationValidator.build_deterministic_fallback(
                        classification
                    )
                    report = ValidationReport(
                        is_valid=False,
                        status="FALLBACK_APPLIED",
                        violations=retry_report.violations,
                    )

            return self._assemble_response(
                incident_id=incident_id,
                classification=classification,
                executed_tools=toolkit.executed_tools,
                retrieved_runbooks=toolkit.retrieved_runbooks,
                draft=validated_draft,
                validation=report,
                fingerprint=fingerprint,
            )

        except Exception as exc:
            logger.exception("Agent LLM execution failed; serving fallback: %s", exc)
            if not toolkit.executed_tools:
                self._run_baseline_diagnostics(toolkit)
            fallback = RecommendationValidator.build_deterministic_fallback(classification)
            safe_err = mask_secrets(str(exc)) or ""
            detail = f": {safe_err[:160]}" if safe_err else ""
            return self._assemble_response(
                incident_id=incident_id,
                classification=classification,
                executed_tools=toolkit.executed_tools,
                retrieved_runbooks=toolkit.retrieved_runbooks,
                draft=fallback,
                validation=ValidationReport(
                    is_valid=False,
                    status="FALLBACK_APPLIED",
                    violations=[f"LLM pipeline error: {type(exc).__name__}{detail}"],
                ),
                fingerprint=fingerprint,
            )

    async def _run_tool_loop(
        self,
        messages: list[dict[str, Any]],
        toolkit: DiagnosticToolkit,
    ) -> str:
        assert self.client is not None
        for _ in range(self.max_tool_rounds):
            response = await self.client.chat.completions.create(  # type: ignore[call-overload]
                model=self.model,
                messages=messages,
                tools=TOOL_DEFINITIONS,
                tool_choice="auto",
                temperature=0.1,
            )
            msg = response.choices[0].message
            if not msg.tool_calls:
                if msg.content:
                    return msg.content
                break

            messages.append(msg.model_dump(exclude_none=True))
            for tc in msg.tool_calls:
                tool_result = toolkit.execute(tc.function.name, tc.function.arguments)
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc.id,
                        "content": json.dumps(tool_result),
                    }
                )

        final_resp = await self.client.chat.completions.create(  # type: ignore[call-overload]
            model=self.model,
            messages=messages,
            response_format={"type": "json_object"},
            temperature=0.1,
        )
        return final_resp.choices[0].message.content or "{}"

    @staticmethod
    def _run_baseline_diagnostics(toolkit: DiagnosticToolkit) -> None:
        for name in (
            "inspect_auth_context",
            "analyze_rate_limit_headers",
            "extract_error_signatures",
            "search_internal_runbooks",
        ):
            toolkit.execute(name)

    @staticmethod
    def _assemble_response(
        incident_id: str,
        classification: Any,
        executed_tools: list[str],
        retrieved_runbooks: list[RunbookMatch],
        draft: LLMRemediationDraft,
        validation: ValidationReport,
        fingerprint: str,
    ) -> TroubleshootResponse:
        return TroubleshootResponse(
            incident_id=incident_id,
            classification=classification,
            diagnostics_executed=executed_tools,
            retrieved_runbooks=retrieved_runbooks,
            root_cause=draft.root_cause,
            confidence=draft.confidence,
            remediation_steps=draft.steps,
            verification_checks=draft.verification_checks,
            validation=validation,
            deduplication=DeduplicationMeta(
                fingerprint=fingerprint,
                is_duplicate=False,
                occurrence_count=1,
                backend="memory",
                ttl_remaining_seconds=0,
            ),
        )
