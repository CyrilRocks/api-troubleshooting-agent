import json
from dataclasses import replace
from pathlib import Path

from scripts.eval_agent import (
    EvalThresholds,
    evaluate_thresholds,
    render_markdown_scorecard,
    run_evaluation_sync,
)
from scripts.eval_agent import (
    main as eval_cli_main,
)


def test_golden_dataset_meets_100_percent_sre_benchmarks():
    summary = run_evaluation_sync(live_llm=False)

    assert summary.passed_all_thresholds is True
    assert summary.total_incident_cases == 8
    assert summary.classification_accuracy == 1.0
    assert summary.severity_accuracy == 1.0
    assert summary.retryable_accuracy == 1.0
    assert summary.rag_evaluated_cases == 4
    assert summary.rag_hit_rate == 1.0
    assert summary.secret_redaction_rate == 1.0
    assert summary.validator_catch_rate == 1.0
    assert summary.validator_false_positive_rate == 0.0


def test_threshold_gate_flags_regressions():
    baseline = run_evaluation_sync(live_llm=False)
    degraded = replace(
        baseline,
        classification_accuracy=0.80,
        validator_catch_rate=0.75,
        validator_false_positive_rate=0.15,
    )
    failures = evaluate_thresholds(degraded, EvalThresholds())
    assert len(failures) == 3

    scorecard = render_markdown_scorecard(
        replace(degraded, passed_all_thresholds=False, threshold_failures=failures)
    )
    assert "FAILED" in scorecard
    assert "Threshold Violations" in scorecard


def test_eval_cli_writes_json_artifact_and_step_summary(tmp_path: Path, monkeypatch):
    report_file = tmp_path / "artifacts" / "eval-report.json"
    summary_md = tmp_path / "step_summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_md))

    exit_code = eval_cli_main(["--output", str(report_file)])
    assert exit_code == 0
    assert report_file.exists()

    payload = json.loads(report_file.read_text(encoding="utf-8"))
    assert payload["passed_all_thresholds"] is True
    assert payload["validator_catch_rate"] == 1.0
    assert "Benchmark Scorecard (`PASSED`)" in summary_md.read_text(encoding="utf-8")
