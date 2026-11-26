"""Centralized Prometheus telemetry for the API Troubleshooting Agent."""

from prometheus_client import (
    CONTENT_TYPE_LATEST,
    REGISTRY,
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
)


class MetricsCollector:
    """Centralized Prometheus telemetry for HTTP, security, diagnostics, dedup, and alerting."""

    def __init__(self, registry: CollectorRegistry | None = None) -> None:
        self.registry: CollectorRegistry = registry or CollectorRegistry()

        self.http_requests_total = Counter(
            "agent_http_requests_total",
            "Total HTTP requests handled by the troubleshooting service.",
            labelnames=("method", "route", "status_code"),
            registry=self.registry,
        )
        self.http_request_duration_seconds = Histogram(
            "agent_http_request_duration_seconds",
            "End-to-end HTTP request latency in seconds.",
            labelnames=("method", "route"),
            buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0),
            registry=self.registry,
        )
        self.auth_failures_total = Counter(
            "agent_auth_failures_total",
            "Total rejected requests due to missing or invalid X-API-Key credentials.",
            labelnames=("reason",),
            registry=self.registry,
        )
        self.inbound_rate_limit_exceeded_total = Counter(
            "agent_inbound_rate_limit_exceeded_total",
            "Total inbound API requests rejected by the rate limiter (HTTP 429).",
            labelnames=("route",),
            registry=self.registry,
        )
        self.incidents_classified_total = Counter(
            "agent_incidents_classified_total",
            "Total API incidents triaged by service, environment, category, and severity.",
            labelnames=("service_name", "environment", "category", "severity"),
            registry=self.registry,
        )
        self.dedup_lookups_total = Counter(
            "agent_dedup_lookups_total",
            "Incident deduplication cache lookups by result (hit, miss, bypass) and backend.",
            labelnames=("result", "backend"),
            registry=self.registry,
        )
        self.diagnostic_tool_executions_total = Counter(
            "agent_diagnostic_tool_executions_total",
            "Count of local and RAG diagnostic tool executions.",
            labelnames=("tool_name",),
            registry=self.registry,
        )
        self.validation_outcomes_total = Counter(
            "agent_validation_outcomes_total",
            "AI recommendation safety-gate validation outcomes.",
            labelnames=("status",),
            registry=self.registry,
        )
        self.alert_notifications_total = Counter(
            "agent_alert_notifications_total",
            "Outbound Slack and PagerDuty notification attempts and suppressions.",
            labelnames=("channel", "outcome"),
            registry=self.registry,
        )
        self.indexed_runbook_sections = Gauge(
            "agent_indexed_runbook_sections",
            "Number of Markdown SRE runbook sections indexed in memory.",
            registry=self.registry,
        )

    def render_latest(self) -> tuple[bytes, str]:
        return generate_latest(self.registry), CONTENT_TYPE_LATEST


DEFAULT_METRICS = MetricsCollector(registry=REGISTRY)
