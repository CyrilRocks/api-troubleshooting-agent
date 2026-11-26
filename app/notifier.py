import asyncio
import logging
import os
from typing import Any, Literal

import httpx

from app.classifier import mask_secrets
from app.metrics import DEFAULT_METRICS, MetricsCollector
from app.schemas import (
    ChannelDelivery,
    NotificationReport,
    Severity,
    TroubleshootRequest,
    TroubleshootResponse,
)

logger = logging.getLogger(__name__)

SEVERITY_RANK: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

PAGERDUTY_SEVERITY_MAP: dict[Severity, str] = {
    Severity.CRITICAL: "critical",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "info",
}


class IncidentNotifier:
    """Dispatches storm-safe Slack Block Kit and PagerDuty Events API v2 alerts."""

    def __init__(
        self,
        slack_webhook_url: str | None = None,
        pagerduty_routing_key: str | None = None,
        pagerduty_events_url: str | None = None,
        min_severity: Severity | str | None = None,
        http_client: httpx.AsyncClient | None = None,
        metrics: MetricsCollector | None = None,
    ) -> None:
        self.slack_webhook_url = (
            slack_webhook_url
            if slack_webhook_url is not None
            else os.getenv("SLACK_WEBHOOK_URL", "")
        ).strip()

        self.pagerduty_routing_key = (
            pagerduty_routing_key
            if pagerduty_routing_key is not None
            else os.getenv("PAGERDUTY_ROUTING_KEY", "")
        ).strip()

        self.pagerduty_events_url: str = (
            pagerduty_events_url
            or os.getenv("PAGERDUTY_EVENTS_URL")
            or "https://events.pagerduty.com/v2/enqueue"
        )

        if isinstance(min_severity, Severity):
            raw_min = min_severity.value
        else:
            raw_min_str = min_severity or os.getenv("ALERT_MIN_SEVERITY") or "HIGH"
            raw_min = raw_min_str.upper()
        self.min_severity = Severity(raw_min) if raw_min in Severity.__members__ else Severity.HIGH

        self._owns_client = http_client is None
        self._client = http_client or httpx.AsyncClient(timeout=5.0)
        self.metrics = metrics or DEFAULT_METRICS

    def _configured_channels(self) -> list[Literal["slack", "pagerduty"]]:
        channels: list[Literal["slack", "pagerduty"]] = []
        if self.slack_webhook_url:
            channels.append("slack")
        if self.pagerduty_routing_key:
            channels.append("pagerduty")
        return channels

    async def notify_if_needed(
        self,
        request: TroubleshootRequest,
        response: TroubleshootResponse,
    ) -> NotificationReport:
        severity = response.classification.severity
        channels = self._configured_channels()

        if SEVERITY_RANK[severity] < SEVERITY_RANK[self.min_severity]:
            for ch in channels:
                self.metrics.alert_notifications_total.labels(
                    channel=ch, outcome="skipped_severity"
                ).inc()
            return NotificationReport(
                triggered=False,
                suppressed_reason="below_severity_threshold",
            )

        if response.deduplication.is_duplicate:
            for ch in channels:
                self.metrics.alert_notifications_total.labels(
                    channel=ch, outcome="suppressed_duplicate"
                ).inc()
            return NotificationReport(
                triggered=False,
                suppressed_reason="duplicate_incident",
            )

        if not channels:
            return NotificationReport(
                triggered=False,
                suppressed_reason="no_channels_configured",
            )

        tasks = []
        if self.slack_webhook_url:
            tasks.append(self._send_slack(request, response))
        if self.pagerduty_routing_key:
            tasks.append(self._send_pagerduty(request, response))

        deliveries = list(await asyncio.gather(*tasks))
        return NotificationReport(triggered=True, deliveries=deliveries)

    async def _post_with_retry(self, url: str, payload: dict[str, Any]) -> tuple[int | None, str]:
        last_error = "request_failed"
        for attempt in range(2):
            try:
                resp = await self._client.post(url, json=payload)
                if resp.status_code in (429, 500, 502, 503, 504) and attempt == 0:
                    await asyncio.sleep(0.25)
                    continue
                return resp.status_code, (resp.text[:200] or "ok")
            except httpx.HTTPError as exc:
                last_error = type(exc).__name__
                if attempt == 0:
                    await asyncio.sleep(0.25)
        return None, last_error

    async def _send_slack(
        self,
        request: TroubleshootRequest,
        response: TroubleshootResponse,
    ) -> ChannelDelivery:
        severity = response.classification.severity.value
        category = response.classification.category.value
        first_step = response.remediation_steps[0].action if response.remediation_steps else "N/A"
        runbook_ref = (
            f"{response.retrieved_runbooks[0].source_file} "
            f"({response.retrieved_runbooks[0].section})"
            if response.retrieved_runbooks
            else "Built-in SRE Playbook"
        )

        payload: dict[str, Any] = {
            "text": f"[{severity}] {request.service_name} ({request.environment}): {category}",
            "blocks": [
                {
                    "type": "header",
                    "text": {
                        "type": "plain_text",
                        "text": f"[{severity}] API Incident: {request.service_name}"[:150],
                        "emoji": True,
                    },
                },
                {
                    "type": "section",
                    "fields": [
                        {"type": "mrkdwn", "text": f"*Environment:*\n{request.environment}"},
                        {"type": "mrkdwn", "text": f"*Category:*\n`{category}`"},
                        {
                            "type": "mrkdwn",
                            "text": f"*Incident ID:*\n`{response.incident_id}`",
                        },
                        {
                            "type": "mrkdwn",
                            "text": f"*Fingerprint:*\n`{response.deduplication.fingerprint}`",
                        },
                    ],
                },
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": (
                            f"*Root Cause:* {response.root_cause}\n*Immediate Action:* {first_step}"
                        )[:2900],
                    },
                },
                {
                    "type": "context",
                    "elements": [
                        {
                            "type": "mrkdwn",
                            "text": (
                                f"Runbook: *{runbook_ref}* | "
                                f"Validation: `{response.validation.status}`"
                            ),
                        }
                    ],
                },
            ],
        }

        status_code, detail = await self._post_with_retry(self.slack_webhook_url, payload)
        delivered = status_code is not None and 200 <= status_code < 300
        self.metrics.alert_notifications_total.labels(
            channel="slack",
            outcome="sent" if delivered else "failed",
        ).inc()
        return ChannelDelivery(
            channel="slack",
            delivered=delivered,
            status_code=status_code,
            detail=detail,
        )

    async def _send_pagerduty(
        self,
        request: TroubleshootRequest,
        response: TroubleshootResponse,
    ) -> ChannelDelivery:
        safe_url = mask_secrets(request.http_context.url) if request.http_context else "n/a"

        pd_payload: dict[str, Any] = {
            "routing_key": self.pagerduty_routing_key,
            "event_action": "trigger",
            "dedup_key": response.deduplication.fingerprint,
            "client": "AI API Troubleshooting Agent",
            "payload": {
                "summary": (
                    f"[{request.environment.upper()}] {request.service_name} "
                    f"{response.classification.category.value}: {response.root_cause}"
                )[:1024],
                "source": f"{request.service_name}.{request.environment}",
                "severity": PAGERDUTY_SEVERITY_MAP[response.classification.severity],
                "component": request.service_name,
                "class": response.classification.category.value,
                "custom_details": {
                    "incident_id": response.incident_id,
                    "confidence": response.confidence,
                    "endpoint": safe_url,
                    "validation_status": response.validation.status,
                    "remediation_steps": [
                        f"{s.order}. {s.action}" for s in response.remediation_steps
                    ],
                    "matched_runbooks": [
                        f"{r.source_file} :: {r.section}" for r in response.retrieved_runbooks
                    ],
                },
            },
        }

        status_code, detail = await self._post_with_retry(self.pagerduty_events_url, pd_payload)
        delivered = status_code in (200, 202)
        self.metrics.alert_notifications_total.labels(
            channel="pagerduty",
            outcome="sent" if delivered else "failed",
        ).inc()
        return ChannelDelivery(
            channel="pagerduty",
            delivered=delivered,
            status_code=status_code,
            detail=detail,
        )

    async def close(self) -> None:
        if self._owns_client:
            await self._client.aclose()
