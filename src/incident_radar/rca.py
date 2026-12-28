"""Deterministic domain-grouped Root Cause Analysis (RCA) with Silver evidence."""

from __future__ import annotations

from collections import defaultdict
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from incident_radar.models import IncidentReport, MetricAlert, MetricWindow
from incident_radar.pipeline import fetch_silver_attribution, fetch_silver_evidence

SPECIFIC_DOMAINS = ("iam_kms_s3", "lambda_compute", "api_cost")

DOMAIN_TEMPLATES: dict[str, dict[str, Any]] = {
    "iam_kms_s3": {
        "scenario": "iam_kms_s3_access_denied",
        "severity": "HIGH",
        "title": "SSE-KMS GenerateDataKey & S3 PutObject AccessDenied Spike",
        "error_codes": ["KMS.AccessDeniedException", "AccessDenied"],
        "remediation_steps": (
            "Evaluate explicit Deny statements, SCPs, and permission boundaries first.",
            "Verify the caller's identity policy allows s3:PutObject only on the target "
            "prefix and kms:GenerateDataKey / kms:Decrypt on the specific CMK ARN.",
            "Update the KMS Key Policy to delegate data-plane actions via kms:ViaService "
            "for S3 and SNS (both IAM policy and KMS Key Policy must allow the operation).",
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
                    "Sid": "AllowKmsViaS3AndSns",
                    "Effect": "Allow",
                    "Action": ["kms:GenerateDataKey", "kms:Decrypt"],
                    "Resource": (
                        "arn:aws:kms:us-east-1:123456789012:key/"
                        "11112222-3333-4444-5555-666677778888"
                    ),
                    "Condition": {
                        "StringEquals": {
                            "kms:ViaService": [
                                "s3.us-east-1.amazonaws.com",
                                "sns.us-east-1.amazonaws.com",
                            ]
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
        "remediation_steps": (
            "Inspect CloudWatch Logs for the affected function to pinpoint the stalled "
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
                    "Resource": ("arn:aws:sqs:us-east-1:123456789012:incident-radar-enricher-dlq"),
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
        "remediation_steps": (
            "Verify source IP and principal ARN in Silver evidence to confirm whether traffic "
            "is a misbehaving partner integration rather than distributed abuse.",
            "Apply an AWS WAF rate-based rule or API Gateway Usage Plan throttling cap scoped "
            "to the offending client/API key immediately.",
            "Coordinate with the client owner to enable exponential backoff with full jitter "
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


def _render_title(domain: str, default_title: str, attribution: dict[str, Any]) -> str:
    total = int(attribution.get("total_errors", 0))
    share = float(attribution.get("top_caller_share", 0.0))
    if domain == "api_cost" and total > 0 and share < 0.5:
        return "Distributed HTTP 503 Spike & Cost Anomaly"
    return default_title


def _render_summary(domain: str, attribution: dict[str, Any]) -> str:
    total = int(attribution.get("total_errors", 0))
    top_count = int(attribution.get("top_caller_count", 0))
    share = float(attribution.get("top_caller_share", 0.0))
    principal = str(attribution.get("top_principal") or "unknown principal")
    source_ip = str(attribution.get("top_source_ip") or "unknown IP")
    resource = str(attribution.get("top_resource") or "unknown resource")
    share_pct = f"{share * 100:.1f}%"
    share_clause = (
        f"accounting for {share_pct} ({top_count}/{total}) of matching errors"
        if total > 0
        else "with no matching Silver error rows"
    )
    prefix = "Template hypothesis (from full-incident Silver aggregation):"

    if domain == "iam_kms_s3":
        return (
            f"{prefix} Top caller {principal} (source IP {source_ip}, {share_clause}) hit "
            f"sustained HTTP 403 responses targeting {resource}. For SSE-KMS writes, both the "
            "IAM identity policy and the customer-managed KMS key policy must allow the action; "
            "verify missing key-user grants or explicit denies."
        )
    if domain == "lambda_compute":
        return (
            f"{prefix} Function {resource} (top caller {principal}, {share_clause}) experienced "
            "repeated timeout and/or throttle failures. Pattern is consistent with slow downstream "
            "dependencies holding reserved concurrency slots until queued calls fail with 429."
        )
    if total > 0 and share < 0.5:
        return (
            f"{prefix} Distributed HTTP 503 spike and estimated cost anomaly observed on "
            f"{resource}; top caller {principal} (source IP {source_ip}) represents only "
            f"{share_pct} ({top_count}/{total}) of errors, indicating multi-client or shared "
            "backend saturation rather than a single-client retry loop."
        )
    return (
        f"{prefix} Elevated API Gateway HTTP 503 responses and estimated cost spike observed on "
        f"{resource} with top caller {principal} (source IP {source_ip}, {share_clause}). "
        "Pattern matches unthrottled client retry amplification without exponential backoff."
    )


def _render_policy_snippet(
    domain: str,
    template_snippet: dict[str, Any] | None,
    attribution: dict[str, Any],
) -> dict[str, Any] | None:
    if template_snippet is None:
        return None
    snippet = deepcopy(template_snippet)
    if domain == "iam_kms_s3":
        top_kms = attribution.get("top_kms_resource")
        top_s3 = attribution.get("top_s3_resource")
        for stmt in snippet.get("Statement", []):
            if stmt.get("Sid") == "AllowKmsViaS3AndSns" and top_kms:
                stmt["Resource"] = str(top_kms)
            elif stmt.get("Sid") == "AllowBronzePutObjectScoped" and top_s3:
                bucket_prefix = str(top_s3).split("/", 1)[0]
                stmt["Resource"] = f"{bucket_prefix}/bronze/*"
    return snippet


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
        error_codes = list(template["error_codes"])
        attribution = fetch_silver_attribution(
            db_path=db_path,
            start_window=start_w,
            end_window=end_w,
            error_codes=error_codes,
        )
        evidence = fetch_silver_evidence(
            db_path=db_path,
            start_window=start_w,
            end_window=end_w,
            error_codes=error_codes,
            limit=5,
        )

        incidents.append(
            IncidentReport(
                incident_id=f"INC-{idx:03d}",
                scenario=str(template["scenario"]),
                domain=domain,
                severity=str(template["severity"]),
                title=_render_title(domain, str(template["title"]), attribution),
                start_window=start_w,
                end_window=end_w,
                start_time=start_window_obj.window_start,
                end_time=_window_end_iso(end_window_obj.window_start),
                duration_minutes=(end_w - start_w + 1) * 5,
                triggered_metrics=triggered_metrics,
                peak_signals=peak_signals,
                root_cause_summary=_render_summary(domain, attribution),
                remediation_steps=tuple(template["remediation_steps"]),
                iam_kms_policy_snippet=_render_policy_snippet(
                    domain, template["iam_kms_policy_snippet"], attribution
                ),
                runbook_path=str(template["runbook_path"]),
                evidence_events=tuple(evidence),
            )
        )

    return incidents
