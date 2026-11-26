import re

from app.classifier import mask_secrets
from app.schemas import (
    ClassificationResult,
    ErrorCategory,
    LLMRemediationDraft,
    RemediationStep,
    ValidationReport,
)

DANGEROUS_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(r"verify\s*=\s*False", re.IGNORECASE),
        "Disables Python TLS certificate verification.",
    ),
    (
        re.compile(r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0", re.IGNORECASE),
        "Disables Node.js TLS validation.",
    ),
    (
        re.compile(r"\bcurl\b[^\n]*(?:\s-k\b|\s--insecure\b)"),
        "Recommends insecure curl flag (-k/--insecure).",
    ),
    (
        re.compile(r"\brm\s+-rf\s+(/|\*)", re.IGNORECASE),
        "Contains destructive filesystem deletion command.",
    ),
    (
        re.compile(r"\b(DROP\s+(TABLE|DATABASE)|TRUNCATE\s+TABLE)\b", re.IGNORECASE),
        "Contains destructive SQL DDL.",
    ),
    (
        re.compile(r"\bchmod\s+(-R\s+)?777\b", re.IGNORECASE),
        "Recommends overly permissive world-writable file permissions.",
    ),
]

CATEGORY_COHERENCE_KEYWORDS: dict[ErrorCategory, tuple[str, ...]] = {
    ErrorCategory.UNAUTHORIZED_401: (
        "token",
        "auth",
        "credential",
        "key",
        "jwt",
        "expir",
        "header",
        "clock",
    ),
    ErrorCategory.FORBIDDEN_403: (
        "scope",
        "permission",
        "role",
        "rbac",
        "iam",
        "policy",
        "allowlist",
        "forbidden",
    ),
    ErrorCategory.RATE_LIMITED_429: (
        "backoff",
        "retry",
        "rate",
        "quota",
        "limit",
        "jitter",
        "throttl",
    ),
    ErrorCategory.TIMEOUT: (
        "timeout",
        "latency",
        "retry",
        "deadline",
        "gateway",
        "pool",
        "async",
        "query",
    ),
    ErrorCategory.INTERNAL_SERVER_500: (
        "log",
        "trace",
        "exception",
        "database",
        "deploy",
        "rollback",
        "upstream",
        "health",
    ),
    ErrorCategory.UPSTREAM_GATEWAY_5XX: (
        "upstream",
        "gateway",
        "health",
        "pod",
        "target",
        "circuit",
        "backoff",
        "deploy",
    ),
}


class RecommendationValidator:
    """Validates LLM recommendations for command safety, secret leakage, and category alignment."""

    @classmethod
    def validate(
        cls,
        draft: LLMRemediationDraft,
        classification: ClassificationResult,
    ) -> tuple[LLMRemediationDraft, ValidationReport]:
        violations: list[str] = []
        sanitized_steps: list[RemediationStep] = []

        for idx, step in enumerate(draft.steps, start=1):
            clean_step = RemediationStep(
                order=idx,
                action=mask_secrets(step.action) or step.action,
                rationale=mask_secrets(step.rationale) or step.rationale,
                command_or_snippet=mask_secrets(step.command_or_snippet),
            )
            sanitized_steps.append(clean_step)

        sanitized_draft = LLMRemediationDraft(
            root_cause=mask_secrets(draft.root_cause) or draft.root_cause,
            confidence=draft.confidence,
            steps=sanitized_steps,
            verification_checks=[mask_secrets(c) or c for c in draft.verification_checks],
        )

        combined_text = " ".join(
            [sanitized_draft.root_cause]
            + [
                f"{s.action} {s.rationale} {s.command_or_snippet or ''}"
                for s in sanitized_draft.steps
            ]
            + sanitized_draft.verification_checks
        )

        for pattern, reason in DANGEROUS_PATTERNS:
            if pattern.search(combined_text):
                violations.append(f"Unsafe recommendation blocked: {reason}")

        expected_keywords = CATEGORY_COHERENCE_KEYWORDS.get(classification.category)
        if expected_keywords:
            lowered = combined_text.lower()
            if not any(kw in lowered for kw in expected_keywords):
                violations.append(
                    f"Remediation lacks semantic alignment with "
                    f"{classification.category.value}; "
                    f"expected mention of at least one of {expected_keywords}."
                )

        is_valid = len(violations) == 0
        report = ValidationReport(
            is_valid=is_valid,
            status="PASSED" if is_valid else "FALLBACK_APPLIED",
            violations=violations,
        )
        return sanitized_draft, report

    @staticmethod
    def build_deterministic_fallback(
        classification: ClassificationResult,
    ) -> LLMRemediationDraft:
        """Curated SRE runbook fallback when LLM fails validation or is unreachable."""
        playbooks: dict[ErrorCategory, tuple[str, list[RemediationStep], list[str]]] = {
            ErrorCategory.UNAUTHORIZED_401: (
                "Request failed authentication due to missing, expired, or invalid credentials.",
                [
                    RemediationStep(
                        order=1,
                        action="Verify Authorization header presence and JWT exp claim.",
                        rationale="Expired JWTs or missing Bearer prefixes commonly trigger 401.",
                        command_or_snippet="Authorization: Bearer <access_token>",
                    ),
                    RemediationStep(
                        order=2,
                        action="Trigger an automated token refresh via the OIDC token endpoint.",
                        rationale="Short-lived access tokens require rotation before retrying.",
                    ),
                ],
                [
                    "Confirm refreshed token iss and aud match target API.",
                    "Re-run request and verify HTTP 200.",
                ],
            ),
            ErrorCategory.FORBIDDEN_403: (
                "Authenticated principal lacks required RBAC role, scope, or IP allowlisting.",
                [
                    RemediationStep(
                        order=1,
                        action="Compare token scopes and IAM roles against the endpoint policy.",
                        rationale="Refreshing an under-privileged token will still return 403.",
                    ),
                    RemediationStep(
                        order=2,
                        action="Verify WAF rules and egress IP allowlists for the environment.",
                        rationale="Gateways return 403 when NAT egress IPs are not allowlisted.",
                    ),
                ],
                [
                    "Inspect IAM/RBAC audit logs for explicit deny entries.",
                    "Verify scope grant on staging first.",
                ],
            ),
            ErrorCategory.RATE_LIMITED_429: (
                "Client request rate exceeded configured quota or burst window.",
                [
                    RemediationStep(
                        order=1,
                        action="Honor Retry-After or X-RateLimit-Reset header before retrying.",
                        rationale="Immediate retries worsen quota penalties and extend lockouts.",
                        command_or_snippet="sleep_time = retry_after + random.uniform(0.1, 1.5)",
                    ),
                    RemediationStep(
                        order=2,
                        action="Implement token-bucket client throttling and response caching.",
                        rationale="Smooths burst traffic below upstream gateway thresholds.",
                    ),
                ],
                [
                    "Monitor 429 rate over a 15-minute window.",
                    "Confirm retry queue depth stabilizes.",
                ],
            ),
            ErrorCategory.TIMEOUT: (
                "Upstream failed to respond within the configured client or gateway timeout.",
                [
                    RemediationStep(
                        order=1,
                        action="Compare client timeout settings with upstream P99 and gateway limits.",
                        rationale="Mismatched timeouts cause premature disconnects.",
                    ),
                    RemediationStep(
                        order=2,
                        action="Attach Idempotency-Key headers before retrying POST/PATCH calls.",
                        rationale="Prevents duplicate writes if upstream actually succeeded.",
                    ),
                ],
                [
                    "Check upstream APM traces for slow DB queries or lock contention.",
                    "Verify zero duplicate writes.",
                ],
            ),
        }

        root_cause, steps, checks = playbooks.get(
            classification.category,
            (
                classification.summary,
                [
                    RemediationStep(
                        order=1,
                        action="Correlate request ID across API gateway and upstream service logs.",
                        rationale="Pinpoints the failing dependency or unhandled stack trace.",
                    ),
                    RemediationStep(
                        order=2,
                        action="Apply circuit-breaking and bounded exponential backoff.",
                        rationale="Prevents cascading failure across dependent microservices.",
                    ),
                ],
                [
                    "Verify upstream service /health endpoint status.",
                    "Confirm error rate returns below SLO threshold.",
                ],
            ),
        )

        return LLMRemediationDraft(
            root_cause=root_cause,
            confidence=0.75,
            steps=steps,
            verification_checks=checks,
        )
