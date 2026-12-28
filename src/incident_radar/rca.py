"""Deterministic domain-grouped Root Cause Analysis (RCA) with Silver evidence."""

from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from incident_radar.models import IncidentReport, MetricAlert, MetricWindow
from incident_radar.pipeline import fetch_silver_evidence

SPECIFIC_DOMAINS = ("iam_kms_s3", "lambda_compute", "api_cost")

DOMAIN_TEMPLATES: dict[str, dict[str, Any]] = {
    "iam_kms_s3": {
        "scenario": "iam_kms_s3_access_denied",
        "severity": "HIGH",
        "title": "SSE-KMS GenerateDataKey & S3 PutObject AccessDenied Spike",
        "error_codes": ["KMS.AccessDeniedException", "AccessDenied"],
        "root_cause_summary": (
            "The ingestion role (incident-radar-ingest-role) received sustained HTTP 403 "
            "responses on kms:GenerateDataKey and s3:PutObject. Both the IAM identity policy "
            "and the customer-managed KMS key policy must allow the action; missing key-user "
            "grant or an explicit deny blocks SSE-KMS encrypted writes to bronze/."
        ),
        "remediation_steps": (
            "Evaluate explicit Deny statements, SCPs, and permission boundaries first.",
            "Verify the ingest role's identity policy allows s3:PutObject only on the bronze/ "
            "prefix and kms:GenerateDataKey / kms:Decrypt on the specific CMK ARN.",
            "Update the KMS Key Policy to grant Key User access to incident-radar-ingest-role "
            "scoped with kms:ViaService = s3.us-east-1.amazonaws.com.",
            "Confirm requests enforce TLS (aws:SecureTransport) and SSE-KMS headers.",
            "Validate recovery with a single synthetic PutObject and verify CloudTrail shows "
            "status 200 before replaying failed batches.",
        ),
        "iam_kms_policy_snippet": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "AllowBronzePutObjectScoped",
                    "Effect": "Allow",
                    "Action": ["s3:PutObject", "s3:GetObject"],
                    "Resource": "arn:aws:s3:::incident-radar-telemetry-dev/bronze/*",
                },
                {
                    "Sid": "AllowKmsViaS3Only",
                    "Effect": "Allow",
                    "Action": ["kms:GenerateDataKey", "kms:Decrypt"],
                    "Resource": (
                        "arn:aws:kms:us-east-1:123456789012:key/"
                        "11112222-3333-4444-5555-666677778888"
                    ),
                    "Condition": {
                        "StringEquals": {
                            "kms:ViaService": "s3.us-east-1.amazonaws.com",
                        }
                    },
                },
            ],
        },
        "runbook_path": "docs/runbooks/iam-kms-s3-access-denied.md",
    },
    "lambda_compute": {
        "scenario": "lambda_timeout_throttle",
        "severity": "CRITICAL",
        "title": "Lambda 30s Timeouts Exhausting Reserved Concurrency & Causing Throttles",
        "error_codes": ["Task.TimedOut", "TooManyRequestsException"],
        "root_cause_summary": (
            "incident-radar-enricher hit repeated 30-second Task.TimedOut failures (504), "
            "holding reserved concurrency slots (limit: 10) until queued invocations failed "
            "with TooManyRequestsException (429). Root pattern matches a slow/stalled downstream "
            "dependency without an aggressive client timeout or circuit breaker."
        ),
        "remediation_steps": (
            "Inspect CloudWatch Logs for the enricher function to pinpoint the stalled "
            "downstream call and confirm HTTP client timeouts are shorter than Lambda timeout.",
            "Temporarily increase reserved concurrency only after confirming downstream capacity "
            "can absorb the load (avoid amplifying an outage).",
            "Attach an SQS Dead-Letter Queue (DLQ) / asynchronous failure destination to capture "
            "throttled or timed-out payloads for safe replay.",
            "Right-size memory/timeout and decouple bursty callers behind SQS with partial "
            "batch failure reporting.",
            "Monitor Throttles and Duration P95 across two clean 5-minute windows post-fix.",
        ),
        "iam_kms_policy_snippet": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "AllowSendToLambdaDlq",
                    "Effect": "Allow",
                    "Action": ["sqs:SendMessage"],
                    "Resource": (
                        "arn:aws:sqs:us-east-1:123456789012:incident-radar-enricher-dlq"
                    ),
                }
            ],
        },
        "runbook_path": "docs/runbooks/lambda-timeout-throttle.md",
    },
    "api_cost": {
        "scenario": "api_burst_cost_anomaly",
        "severity": "HIGH",
        "title": "Single-Client API Retry Storm Driving 503 Errors & Cost Anomaly",
        "error_codes": ["ServiceUnavailableException"],
        "root_cause_summary": (
            "A sharp surge of API Gateway requests originating from partner-sync-client "
            "(198.51.100.77) saturated backend capacity, returning ~60% HTTP 503 errors while "
            "driving an order-of-magnitude spike in per-window estimated AWS request cost. "
            "Pattern is classic unthrottled client retry amplification without exponential backoff."
        ),
        "remediation_steps": (
            "Verify source IP and principal ARN in Silver evidence to confirm whether traffic "
            "is a misbehaving partner integration rather than distributed abuse.",
            "Apply an AWS WAF rate-based rule or API Gateway Usage Plan throttling cap scoped "
            "to the offending client/API key immediately.",
            "Coordinate with the partner owner to enable exponential backoff with full jitter "
            "and cap maximum retry attempts.",
            "Confirm AWS Budgets and Cost Anomaly Detection alerts are active to bound FinOps "
            "blast radius on future retry storms.",
            "Re-check HTTP 503 count and estimated cost per 5-minute window return to baseline.",
        ),
        "iam_kms_policy_snippet": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "AllowWafRateLimitUpdate",
                    "Effect": "Allow",
                    "Action": ["wafv2:GetWebACL", "wafv2:UpdateWebACL"],
                    "Resource": (
                        "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/"
                        "incident-radar-api-guard/00000000-0000-0000-0000-000000000000"
                    ),
                }
            ],
        },
        "runbook_path": "docs/runbooks/api-burst-cost-anomaly.md",
    },
}


def _merge_episodes(window_indices: list[int], max_gap: int = 1) -> list[tuple[int, int]]:
    if not window_indices:
        return []
    ordered = sorted(set(window_indices))
    episodes: list[tuple[int, int]] = []
    start = prev = ordered[0]
    for w_idx in ordered[1:]:
        if w_idx - prev <= max_gap + 1:
            prev = w_idx
        else:
            episodes.append((start, prev))
            start = prev = w_idx
    episodes.append((start, prev))
    return episodes


def _window_end_iso(window_start: str) -> str:
    dt = datetime.fromisoformat(window_start.replace("Z", "+00:00")).astimezone(UTC)
    return (dt + timedelta(minutes=5)).isoformat().replace("+00:00", "Z")


def build_incidents(
    windows: list[MetricWindow],
    alerts: list[MetricAlert],
    db_path: Path,
) -> list[IncidentReport]:
    """Correlate metric alerts by domain and time into numbered IncidentReports."""
    if not alerts:
        return []

    windows_by_idx = {w.window_index: w for w in windows}
    alerts_by_window: dict[int, list[MetricAlert]] = defaultdict(list)
    for alert in alerts:
        alerts_by_window[alert.window_index].append(alert)

    # Group alerts into specific operational domains
    domain_window_alerts: dict[str, dict[int, list[MetricAlert]]] = defaultdict(
        lambda: defaultdict(list)
    )
    for w_idx, w_alerts in sorted(alerts_by_window.items()):
        active_specific = sorted({a.domain for a in w_alerts if a.domain in SPECIFIC_DOMAINS})
        for alert in w_alerts:
            if alert.domain in SPECIFIC_DOMAINS:
                domain_window_alerts[alert.domain][w_idx].append(alert)
            elif active_specific:
                for target_domain in active_specific:
                    domain_window_alerts[target_domain][w_idx].append(alert)
            elif alert.metric_name == "estimated_cost_usd":
                domain_window_alerts["api_cost"][w_idx].append(alert)
            else:
                domain_window_alerts["lambda_compute"][w_idx].append(alert)

    raw_episodes: list[tuple[int, str, int]] = []
    for domain, w_map in domain_window_alerts.items():
        for start_w, end_w in _merge_episodes(list(w_map.keys()), max_gap=1):
            raw_episodes.append((start_w, domain, end_w))

    # Chronological numbering: INC-001, INC-002, INC-003...
    raw_episodes.sort(key=lambda item: (item[0], item[1]))
    incidents: list[IncidentReport] = []

    for idx, (start_w, domain, end_w) in enumerate(raw_episodes, start=1):
        template = DOMAIN_TEMPLATES[domain]
        ep_alerts: list[MetricAlert] = []
        for w_idx in range(start_w, end_w + 1):
            ep_alerts.extend(domain_window_alerts[domain].get(w_idx, ()))

        triggered_metrics = tuple(sorted({a.metric_name for a in ep_alerts}))
        peak_signals: dict[str, float] = {}
        for metric_name in triggered_metrics:
            vals = [a.observed_value for a in ep_alerts if a.metric_name == metric_name]
            peak_signals[metric_name] = round(max(vals), 6)

        start_window_obj = windows_by_idx[start_w]
        end_window_obj = windows_by_idx[end_w]
        evidence = fetch_silver_evidence(
            db_path=db_path,
            start_window=start_w,
            end_window=end_w,
            error_codes=list(template["error_codes"]),
            limit=5,
        )

        incidents.append(
            IncidentReport(
                incident_id=f"INC-{idx:03d}",
                scenario=str(template["scenario"]),
                domain=domain,
                severity=str(template["severity"]),
                title=str(template["title"]),
                start_window=start_w,
                end_window=end_w,
                start_time=start_window_obj.window_start,
                end_time=_window_end_iso(end_window_obj.window_start),
                duration_minutes=(end_w - start_w + 1) * 5,
                triggered_metrics=triggered_metrics,
                peak_signals=peak_signals,
                root_cause_summary=str(template["root_cause_summary"]),
                remediation_steps=tuple(template["remediation_steps"]),
                iam_kms_policy_snippet=template["iam_kms_policy_snippet"],
                runbook_path=str(template["runbook_path"]),
                evidence_events=tuple(evidence),
            )
        )

    return incidents
