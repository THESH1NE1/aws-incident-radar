"""AWS Incident Radar: local telemetry medallion pipeline and statistical RCA."""

from incident_radar.detector import METRIC_SPECS, detect_anomalies
from incident_radar.generator import generate_telemetry, read_events_jsonl, write_events_jsonl
from incident_radar.models import (
    DetectorConfig,
    DetectorEvaluation,
    IncidentReport,
    MetricAlert,
    MetricSpec,
    MetricWindow,
    PipelineStats,
    TelemetryEvent,
)
from incident_radar.pipeline import (
    fetch_silver_attribution,
    fetch_silver_evidence,
    run_medallion_pipeline,
)
from incident_radar.rca import build_incidents
from incident_radar.reporter import write_reports

__version__ = "0.1.0"

__all__ = [
    "DetectorConfig",
    "DetectorEvaluation",
    "IncidentReport",
    "METRIC_SPECS",
    "MetricAlert",
    "MetricSpec",
    "MetricWindow",
    "PipelineStats",
    "TelemetryEvent",
    "__version__",
    "build_incidents",
    "detect_anomalies",
    "fetch_silver_attribution",
    "fetch_silver_evidence",
    "generate_telemetry",
    "read_events_jsonl",
    "run_medallion_pipeline",
    "write_events_jsonl",
    "write_reports",
]
