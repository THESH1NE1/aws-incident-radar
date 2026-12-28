"""Typed data models for telemetry, medallion aggregates, alerts, and RCA reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class TelemetryEvent:
    """Single normalized synthetic AWS telemetry event (CloudTrail / API GW / Lambda / S3)."""

    event_id: str
    timestamp: str
    window_start: str
    window_index: int
    source_service: str
    event_name: str
    resource_arn: str
    principal_arn: str
    source_ip: str
    status_code: int
    error_code: str | None
    error_message: str | None
    latency_ms: float
    estimated_cost_usd: float
    is_injected_fault: bool = False
    fault_scenario: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TelemetryEvent:
        """Construct a TelemetryEvent from a parsed JSON dictionary."""
        return cls(
            event_id=str(data["event_id"]),
            timestamp=str(data["timestamp"]),
            window_start=str(data["window_start"]),
            window_index=int(data["window_index"]),
            source_service=str(data["source_service"]),
            event_name=str(data["event_name"]),
            resource_arn=str(data["resource_arn"]),
            principal_arn=str(data["principal_arn"]),
            source_ip=str(data["source_ip"]),
            status_code=int(data["status_code"]),
            error_code=None if data.get("error_code") is None else str(data["error_code"]),
            error_message=(
                None if data.get("error_message") is None else str(data["error_message"])
            ),
            latency_ms=float(data["latency_ms"]),
            estimated_cost_usd=float(data["estimated_cost_usd"]),
            is_injected_fault=bool(data.get("is_injected_fault", False)),
            fault_scenario=(
                None if data.get("fault_scenario") is None else str(data["fault_scenario"])
            ),
        )


@dataclass(frozen=True)
class MetricWindow:
    """Gold-layer 5-minute aggregated telemetry metrics."""

    window_index: int
    window_start: str
    total_events: int
    error_events: int
    error_rate: float
    access_denied_count: int
    throttle_count: int
    timeout_count: int
    http_503_count: int
    avg_latency_ms: float
    p95_latency_ms: float
    estimated_cost_usd: float
    ground_truth_fault: bool
    ground_truth_scenario: str | None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return asdict(self)


@dataclass(frozen=True)
class PipelineStats:
    """Execution statistics for a Medallion pipeline run."""

    input_events: int
    bronze_inserted: int
    bronze_total: int
    silver_total: int
    gold_windows: int
    db_path: str
    db_size_bytes: int

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return asdict(self)


@dataclass(frozen=True)
class MetricSpec:
    """Configuration for a monitored Gold-layer metric."""

    metric_name: str
    domain: str
    min_std: float
    min_abs_threshold: float
    unit: str = "count"


@dataclass(frozen=True)
class DetectorConfig:
    """Hyperparameters for the dual Rolling Z-score + EWMA anomaly detector."""

    warmup_windows: int = 12
    rolling_window: int = 12
    z_threshold: float = 3.5
    ewma_lambda: float = 0.25
    ewma_l: float = 3.0

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return asdict(self)


@dataclass(frozen=True)
class MetricAlert:
    """Single metric-level anomaly fired in a 5-minute window."""

    window_index: int
    window_start: str
    metric_name: str
    domain: str
    observed_value: float
    baseline_mean: float
    baseline_std: float
    z_score: float
    ewma_value: float
    ewma_ucl: float
    triggered_by: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        data = asdict(self)
        data["triggered_by"] = list(self.triggered_by)
        return data


@dataclass(frozen=True)
class DetectorEvaluation:
    """Window-level offline classification metrics evaluated after warmup."""

    evaluated_windows: int
    warmup_windows: int
    tp: int
    fp: int
    fn: int
    tn: int
    precision: float
    recall: float
    f1: float
    fpr: float
    alerted_windows: tuple[int, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        data = asdict(self)
        data["alerted_windows"] = list(self.alerted_windows)
        return data


@dataclass(frozen=True)
class IncidentReport:
    """Correlated incident episode with Silver-layer evidence and remediation guidance."""

    incident_id: str
    scenario: str
    domain: str
    severity: str
    title: str
    start_window: int
    end_window: int
    start_time: str
    end_time: str
    duration_minutes: int
    triggered_metrics: tuple[str, ...]
    peak_signals: dict[str, float]
    root_cause_summary: str
    remediation_steps: tuple[str, ...]
    iam_kms_policy_snippet: dict[str, Any] | None
    runbook_path: str
    evidence_events: tuple[dict[str, Any], ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        data = asdict(self)
        data["triggered_metrics"] = list(self.triggered_metrics)
        data["remediation_steps"] = list(self.remediation_steps)
        data["evidence_events"] = list(self.evidence_events)
        return data
