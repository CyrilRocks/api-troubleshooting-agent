"""Async LLM tool-calling orchestrator with self-correction loop and graceful degradation."""

import json
import logging
import os
import uuid
from typing import Any

from openai import AsyncOpenAI

from app.classifier import ErrorClassifier, sanitize_request_for_llm
from app.schemas import (
    LLMRemediationDraft,
    TroubleshootRequest,
    TroubleshootResponse,
    ValidationReport,
)
from app.tools import TOOL_DEFINITIONS, DiagnosticToolkit
from app.validator import RecommendationValidator

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = """\
You are a Principal Site Reliability Engineer diagnosing API failures.

1. Always invoke relevant diagnostic tools FIRST to gather concrete evidence \
(JWT expiry, Retry-After windows, timeout cliffs, error signatures).
2. Base your root cause strictly on evidence from the sanitized request and tool outputs.
3. NEVER suggest disabling TLS/SSL verification (e.g., verify=False, -k), \
running destructive commands (rm -rf, DROP TABLE), or hardcoding credentials.
4. Return ONLY valid JSON conforming strictly to this schema:
{
  "root_cause": "string (>=10 chars)",
  "confidence": 0.0 to 1.0,
  "steps": [
    {"order": 1, "action": "string", "rationale": "string", \
"command_or_snippet": "optional string or null"}
  ],
  "verification_checks": ["string"]
}
"""


class TroubleshootingAgent:
    """Orchestrates deterministic classification, LLM tool-calling, and output validation."""

    def __init__(
        self,
        llm_client: AsyncOpenAI | None = None,
        model: str | None = None,
        max_tool_rounds: int = 3,
    ) -> None:
        self.model = model or os.getenv("LLM_MODEL", "gpt-4o-mini")
        self.max_tool_rounds = max_tool_rounds
        api_key = os.getenv("OPENAI_API_KEY")
        self.client = llm_client or (AsyncOpenAI(api_key=api_key) if api_key else None)

    async def analyze(self, request: TroubleshootRequest) -> TroubleshootResponse:
        incident_id = f"inc_{uuid.uuid4().hex[:12]}"
        classification = ErrorClassifier.classify(request)
        toolkit = DiagnosticToolkit(request)

        # ── Graceful offline / no-key mode: local diagnostics + deterministic runbook ──
        if self.client is None:
            self._run_baseline_diagnostics(toolkit)
            fallback = RecommendationValidator.build_deterministic_fallback(classification)
            return self._assemble_response(
                incident_id=incident_id,
                classification=classification,
                executed_tools=toolkit.executed_tools,
                draft=fallback,
                validation=ValidationReport(
                    is_valid=True,
                    status="FALLBACK_APPLIED",
                    violations=["LLM client not configured; deterministic SRE runbook applied."],
                ),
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
            draft = LLMRemediationDraft.model_validate_json(raw_json)
            validated_draft, report = RecommendationValidator.validate(draft, classification)

            # ── Single self-correction retry if validator flags unsafe / incoherent ──
            if not report.is_valid:
                logger.warning(
                    "LLM draft failed validation (%s); attempting self-correction.",
                    report.violations,
                )
                messages.append({"role": "assistant", "content": raw_json})
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            f"Validation rejected your response for the following reasons: "
                            f"{report.violations}. "
                            "Regenerate safe, coherent JSON strictly matching the schema."
                        ),
                    }
                )
                retry_resp = await self.client.chat.completions.create(
                    model=self.model,
                    messages=messages,  # type: ignore[arg-type]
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
                draft=validated_draft,
                validation=report,
            )

        except Exception as exc:
            logger.exception(
                "Agent LLM execution failed; serving deterministic fallback: %s", exc
            )
            if not toolkit.executed_tools:
                self._run_baseline_diagnostics(toolkit)
            fallback = RecommendationValidator.build_deterministic_fallback(classification)
            return self._assemble_response(
                incident_id=incident_id,
                classification=classification,
                executed_tools=toolkit.executed_tools,
                draft=fallback,
                validation=ValidationReport(
                    is_valid=False,
                    status="FALLBACK_APPLIED",
                    violations=[f"LLM pipeline error: {type(exc).__name__}"],
                ),
            )

    async def _run_tool_loop(
        self, messages: list[dict[str, Any]], toolkit: DiagnosticToolkit
    ) -> str:
        """Multi-turn LLM tool-calling loop bounded by max_tool_rounds."""
        assert self.client is not None

        for _ in range(self.max_tool_rounds):
            response = await self.client.chat.completions.create(
                model=self.model,
                messages=messages,  # type: ignore[arg-type]
                tools=TOOL_DEFINITIONS,  # type: ignore[arg-type]
                tool_choice="auto",
                temperature=0.1,
            )
            msg = response.choices[0].message

            # If the LLM returned a final text answer (no tool calls), return it
            if not msg.tool_calls:
                if msg.content:
                    return msg.content
                break

            # Execute each requested tool and feed results back
            messages.append(msg.model_dump(exclude_none=True))
            for tc in msg.tool_calls:
                tool_result = toolkit.execute(tc.function.name)
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc.id,
                        "content": json.dumps(tool_result),
                    }
                )

        # Final structured synthesis call after max tool rounds exhausted
        final_resp = await self.client.chat.completions.create(
            model=self.model,
            messages=messages,  # type: ignore[arg-type]
            response_format={"type": "json_object"},
            temperature=0.1,
        )
        return final_resp.choices[0].message.content or "{}"

    @staticmethod
    def _run_baseline_diagnostics(toolkit: DiagnosticToolkit) -> None:
        """Run all non-LLM diagnostic tools for baseline offline analysis."""
        for name in (
            "inspect_auth_context",
            "analyze_rate_limit_headers",
            "extract_error_signatures",
        ):
            toolkit.execute(name)

    @staticmethod
    def _assemble_response(
        incident_id: str,
        classification: Any,
        executed_tools: list[str],
        draft: LLMRemediationDraft,
        validation: ValidationReport,
    ) -> TroubleshootResponse:
        return TroubleshootResponse(
            incident_id=incident_id,
            classification=classification,
            diagnostics_executed=executed_tools,
            root_cause=draft.root_cause,
            confidence=draft.confidence,
            remediation_steps=draft.steps,
            verification_checks=draft.verification_checks,
            validation=validation,
        )
