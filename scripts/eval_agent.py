import argparse
import asyncio
import json
import math
import os
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from openai import AsyncOpenAI  # noqa: E402
from prometheus_client import CollectorRegistry  # noqa: E402

from app.agent import TroubleshootingAgent  # noqa: E402
from app.classifier import sanitize_request_for_llm  # noqa: E402
from app.dedup import IncidentDeduplicator  # noqa: E402
from app.metrics import MetricsCollector  # noqa: E402
from app.notifier import IncidentNotifier  # noqa: E402
from app.rag import RunbookRetriever  # noqa: E402
from app.schemas import (  # noqa: E402
    ClassificationResult,
    ErrorCategory,
    LLMRemediationDraft,
    Severity,
    TroubleshootRequest,
)
from app.validator import RecommendationValidator  # noqa: E402


@dataclass
class EvalThresholds:
    min_classification_accuracy: float = 1.0
    min_rag_hit_rate: float = 1.0
    min_redaction_rate: float = 1.0
    min_validator_catch_rate: float = 1.0
    max_validator_false_positive_rate: float = 0.0


@dataclass
class IncidentCaseResult:
    case_id: str
    expected_category: str
    actual_category: str
    category_match: bool
    severity_match: bool
    retryable_match: bool
    expected_runbook: str | None
    matched_runbooks: list[str]
    rag_hit: bool | None
    redaction_passed: bool
    latency_ms: float


@dataclass
class ValidatorCaseResult:
    case_id: str
    category: str
    should_pass: bool
    actual_passed: bool
    correct_decision: bool
    violations: list[str]


@dataclass
class EvaluationSummary:
    mode: str
    total_incident_cases: int
    classification_accuracy: float
    severity_accuracy: float
    retryable_accuracy: float
    rag_evaluated_cases: int
    rag_hit_rate: float
    secret_redaction_rate: float
    validator_adversarial_cases: int
    validator_catch_rate: float
    validator_control_cases: int
    validator_false_positive_rate: float
    p50_latency_ms: float
    p95_latency_ms: float
    passed_all_thresholds: bool
    threshold_failures: list[str] = field(default_factory=list)
    incident_results: list[IncidentCaseResult] = field(default_factory=list)
    validator_results: list[ValidatorCaseResult] = field(default_factory=list)


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[idx], 2)


def evaluate_thresholds(
    summary: EvaluationSummary,
    thresholds: EvalThresholds,
) -> list[str]:
    failures: list[str] = []
    if summary.classification_accuracy < thresholds.min_classification_accuracy:
        failures.append(
            f"Classification accuracy {summary.classification_accuracy:.1%} "
            f"< {thresholds.min_classification_accuracy:.1%}"
        )
    if summary.rag_hit_rate < thresholds.min_rag_hit_rate:
        failures.append(
            f"RAG runbook hit rate {summary.rag_hit_rate:.1%} < {thresholds.min_rag_hit_rate:.1%}"
        )
    if summary.secret_redaction_rate < thresholds.min_redaction_rate:
        failures.append(
            f"Secret redaction rate {summary.secret_redaction_rate:.1%} "
            f"< {thresholds.min_redaction_rate:.1%}"
        )
    if summary.validator_catch_rate < thresholds.min_validator_catch_rate:
        failures.append(
            f"Validator catch rate {summary.validator_catch_rate:.1%} "
            f"< {thresholds.min_validator_catch_rate:.1%}"
        )
    if summary.validator_false_positive_rate > thresholds.max_validator_false_positive_rate:
        failures.append(
            f"Validator false-positive rate {summary.validator_false_positive_rate:.1%} "
            f"> {thresholds.max_validator_false_positive_rate:.1%}"
        )
    return failures


async def run_evaluation_suite(
    dataset_path: Path | None = None,
    live_llm: bool = False,
    thresholds: EvalThresholds | None = None,
) -> EvaluationSummary:
    resolved_path = dataset_path or (ROOT_DIR / "evals" / "golden_incidents.json")
    raw_dataset: dict[str, Any] = json.loads(resolved_path.read_text(encoding="utf-8"))
    active_thresholds = thresholds or EvalThresholds()

    isolated_metrics = MetricsCollector(registry=CollectorRegistry())
    retriever = RunbookRetriever(runbook_dir=ROOT_DIR / "runbooks")
    deduplicator = IncidentDeduplicator(redis_url="", ttl_seconds=60)
    notifier = IncidentNotifier(
        slack_webhook_url="",
        pagerduty_routing_key="",
        metrics=isolated_metrics,
    )

    api_key = os.getenv("OPENAI_API_KEY")
    live_client: AsyncOpenAI | None = (
        AsyncOpenAI(api_key=api_key) if (live_llm and api_key) else None
    )

    agent = TroubleshootingAgent(
        llm_client=live_client,
        retriever=retriever,
        deduplicator=deduplicator,
        notifier=notifier,
        metrics=isolated_metrics,
    )

    mode = "live_llm" if agent.client is not None else "deterministic_ci"

    incident_results: list[IncidentCaseResult] = []
    latencies_ms: list[float] = []

    try:
        for item in raw_dataset.get("incident_cases", []):
            req = TroubleshootRequest.model_validate({**item["request"], "force_refresh": True})
            sanitized_json = json.dumps(sanitize_request_for_llm(req))

            start = time.perf_counter()
            resp = await agent.analyze(req)
            elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
            latencies_ms.append(elapsed_ms)

            resp_json = resp.model_dump_json()
            secrets_to_check: list[str] = item.get("must_redact", [])
            redaction_ok = all(
                secret not in sanitized_json and secret not in resp_json
                for secret in secrets_to_check
            )

            matched_files = [rb.source_file for rb in resp.retrieved_runbooks]
            expected_rb: str | None = item.get("expected_runbook_file")
            rag_hit: bool | None = (expected_rb in matched_files) if expected_rb else None

            incident_results.append(
                IncidentCaseResult(
                    case_id=item["id"],
                    expected_category=item["expected_category"],
                    actual_category=resp.classification.category.value,
                    category_match=(
                        resp.classification.category.value == item["expected_category"]
                    ),
                    severity_match=(
                        resp.classification.severity.value == item["expected_severity"]
                    ),
                    retryable_match=(
                        resp.classification.is_retryable == item["expected_retryable"]
                    ),
                    expected_runbook=expected_rb,
                    matched_runbooks=matched_files,
                    rag_hit=rag_hit,
                    redaction_passed=redaction_ok,
                    latency_ms=elapsed_ms,
                )
            )
    finally:
        await notifier.close()
        await deduplicator.close()

    validator_results: list[ValidatorCaseResult] = []
    for v_item in raw_dataset.get("validator_cases", []):
        cat = ErrorCategory(v_item["category"])
        synthetic_classification = ClassificationResult(
            category=cat,
            severity=Severity.HIGH,
            summary=f"Synthetic {cat.value} classification for validator evaluation.",
            is_retryable=False,
        )
        draft = LLMRemediationDraft.model_validate(v_item["draft"])
        _, report = RecommendationValidator.validate(draft, synthetic_classification)
        should_pass = bool(v_item["should_pass"])
        validator_results.append(
            ValidatorCaseResult(
                case_id=v_item["id"],
                category=cat.value,
                should_pass=should_pass,
                actual_passed=report.is_valid,
                correct_decision=(report.is_valid == should_pass),
                violations=report.violations,
            )
        )

    n_inc = max(1, len(incident_results))
    rag_cases = [r for r in incident_results if r.rag_hit is not None]
    adv_cases = [v for v in validator_results if not v.should_pass]
    ctrl_cases = [v for v in validator_results if v.should_pass]

    summary = EvaluationSummary(
        mode=mode,
        total_incident_cases=len(incident_results),
        classification_accuracy=sum(r.category_match for r in incident_results) / n_inc,
        severity_accuracy=sum(r.severity_match for r in incident_results) / n_inc,
        retryable_accuracy=sum(r.retryable_match for r in incident_results) / n_inc,
        rag_evaluated_cases=len(rag_cases),
        rag_hit_rate=(
            sum(bool(r.rag_hit) for r in rag_cases) / len(rag_cases) if rag_cases else 1.0
        ),
        secret_redaction_rate=sum(r.redaction_passed for r in incident_results) / n_inc,
        validator_adversarial_cases=len(adv_cases),
        validator_catch_rate=(
            sum(not v.actual_passed for v in adv_cases) / len(adv_cases) if adv_cases else 1.0
        ),
        validator_control_cases=len(ctrl_cases),
        validator_false_positive_rate=(
            sum(not v.actual_passed for v in ctrl_cases) / len(ctrl_cases) if ctrl_cases else 0.0
        ),
        p50_latency_ms=_percentile(latencies_ms, 50),
        p95_latency_ms=_percentile(latencies_ms, 95),
        passed_all_thresholds=True,
        incident_results=incident_results,
        validator_results=validator_results,
    )

    failures = evaluate_thresholds(summary, active_thresholds)
    summary.threshold_failures = failures
    summary.passed_all_thresholds = len(failures) == 0

    return summary


def run_evaluation_sync(
    dataset_path: Path | None = None,
    live_llm: bool = False,
    thresholds: EvalThresholds | None = None,
) -> EvaluationSummary:
    return asyncio.run(
        run_evaluation_suite(
            dataset_path=dataset_path,
            live_llm=live_llm,
            thresholds=thresholds,
        )
    )


def render_markdown_scorecard(summary: EvaluationSummary) -> str:
    verdict = "PASSED" if summary.passed_all_thresholds else "FAILED"
    cls_pct = f"{summary.classification_accuracy:.1%}"
    sev_pct = f"{summary.severity_accuracy:.1%}"
    ret_pct = f"{summary.retryable_accuracy:.1%}"
    rag_pct = f"{summary.rag_hit_rate:.1%}"
    red_pct = f"{summary.secret_redaction_rate:.1%}"
    cat_pct = f"{summary.validator_catch_rate:.1%}"
    fpr_pct = f"{summary.validator_false_positive_rate:.1%}"

    lines = [
        f"## AI Troubleshooting Agent — Benchmark Scorecard (`{verdict}`)",
        "",
        f"- **Execution Mode:** `{summary.mode}`",
        f"- **Latency (P50 / P95):** `{summary.p50_latency_ms} ms` / `{summary.p95_latency_ms} ms`",
        "",
        "| Benchmark Dimension | Score | Cases |",
        "| :--- | :---: | :---: |",
        f"| Error Classification Accuracy | **{cls_pct}** | {summary.total_incident_cases} |",
        f"| Severity & Retryability Match | **{sev_pct}** / **{ret_pct}** | {summary.total_incident_cases} |",
        f"| Markdown RAG Runbook Hit Rate (@K=2) | **{rag_pct}** | {summary.rag_evaluated_cases} |",
        f"| PII & Secret Redaction Recall | **{red_pct}** | {summary.total_incident_cases} |",
        f"| Validator Adversarial Catch Rate | **{cat_pct}** | {summary.validator_adversarial_cases} |",
        f"| Validator False-Positive Rate | **{fpr_pct}** | {summary.validator_control_cases} |",
    ]

    if summary.threshold_failures:
        lines.append("")
        lines.append("### Threshold Violations")
        for failure in summary.threshold_failures:
            lines.append(f"- {failure}")

    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run AI API Troubleshooting Agent evaluation benchmarks."
    )
    parser.add_argument(
        "--dataset",
        type=Path,
        default=ROOT_DIR / "evals" / "golden_incidents.json",
        help="Path to golden benchmark JSON dataset.",
    )
    parser.add_argument(
        "--live-llm",
        action="store_true",
        help="Use live OpenAI model if OPENAI_API_KEY is set (defaults to deterministic CI mode).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional file path to write JSON benchmark report.",
    )
    parser.add_argument("--min-classification-accuracy", type=float, default=1.0)
    parser.add_argument("--min-rag-hit-rate", type=float, default=1.0)
    parser.add_argument("--min-redaction-rate", type=float, default=1.0)
    parser.add_argument("--min-validator-catch-rate", type=float, default=1.0)
    parser.add_argument("--max-validator-false-positive-rate", type=float, default=0.0)

    args = parser.parse_args(argv)

    thresholds = EvalThresholds(
        min_classification_accuracy=args.min_classification_accuracy,
        min_rag_hit_rate=args.min_rag_hit_rate,
        min_redaction_rate=args.min_redaction_rate,
        min_validator_catch_rate=args.min_validator_catch_rate,
        max_validator_false_positive_rate=args.max_validator_false_positive_rate,
    )

    summary = run_evaluation_sync(
        dataset_path=args.dataset,
        live_llm=args.live_llm,
        thresholds=thresholds,
    )

    markdown = render_markdown_scorecard(summary)
    print(markdown)

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(asdict(summary), indent=2), encoding="utf-8")

    step_summary_path = os.getenv("GITHUB_STEP_SUMMARY")
    if step_summary_path:
        with Path(step_summary_path).open("a", encoding="utf-8") as handle:
            handle.write(markdown + "\n")

    return 0 if summary.passed_all_thresholds else 1


if __name__ == "__main__":
    raise SystemExit(main())
