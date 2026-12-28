"""Deterministic synthetic AWS telemetry generator covering baseline and 3 fault modes."""

from __future__ import annotations

import hashlib
import json
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path

from incident_radar.models import TelemetryEvent

START_TIME_UTC = datetime(2026, 1, 15, 0, 0, 0, tzinfo=UTC)
WINDOW_SECONDS = 300

INGEST_ROLE_ARN = "arn:aws:iam::123456789012:role/incident-radar-ingest-role"
PARTNER_CLIENT_ROLE_ARN = "arn:aws:iam::123456789012:role/partner-sync-client"
KMS_KEY_ARN = "arn:aws:kms:us-east-1:123456789012:key/11112222-3333-4444-5555-666677778888"
S3_BUCKET = "incident-radar-telemetry-dev"
API_RESOURCE_ARN = "arn:aws:execute-api:us-east-1:123456789012:abc123def4/prod/POST/events"
LAMBDA_ARN = "arn:aws:lambda:us-east-1:123456789012:function:incident-radar-enricher"

NORMAL_CLIENT_IPS = (
    "10.0.1.14",
    "10.0.1.27",
    "10.0.2.42",
    "10.0.2.88",
    "10.0.3.19",
)
RETRY_STORM_IP = "198.51.100.77"

# Default 72-window (6h) injection schedule, all strictly after warmup (0..11)
FAULT_WINDOWS: dict[str, tuple[int, int]] = {
    "iam_kms_s3_access_denied": (18, 23),
    "lambda_timeout_throttle": (36, 41),
    "api_burst_cost_anomaly": (54, 59),
}


def _make_event_id(
    seed: int, window_index: int, seq: int, source_service: str, event_name: str
) -> str:
    raw = f"{seed}:{window_index}:{seq}:{source_service}:{event_name}".encode()
    return f"evt-{hashlib.sha256(raw).hexdigest()[:16]}"


def _iso_utc(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")


def _active_scenario(window_index: int, num_windows: int, inject_faults: bool) -> str | None:
    if not inject_faults or num_windows < 24:
        return None
    if num_windows == 72:
        for scenario, (start, end) in FAULT_WINDOWS.items():
            if start <= window_index <= end:
                return scenario
        return None
    # Scale proportionally for non-standard window counts while avoiding warmup (0..11)
    span = max(2, min(6, num_windows // 12))
    starts = (
        int(num_windows * 0.25),
        int(num_windows * 0.50),
        int(num_windows * 0.75),
    )
    for scenario, start in zip(FAULT_WINDOWS.keys(), starts, strict=True):
        if start >= 12 and start <= window_index < start + span and window_index < num_windows:
            return scenario
    return None


def _build_event(
    *,
    seed: int,
    rng: random.Random,
    window_index: int,
    window_dt: datetime,
    seq: int,
    source_service: str,
    event_name: str,
    resource_arn: str,
    principal_arn: str,
    source_ip: str,
    status_code: int,
    error_code: str | None,
    error_message: str | None,
    latency_ms: float,
    estimated_cost_usd: float,
    is_injected_fault: bool,
    fault_scenario: str | None,
) -> TelemetryEvent:
    offset_seconds = rng.uniform(0.0, WINDOW_SECONDS - 0.001)
    ts = window_dt + timedelta(seconds=offset_seconds)
    return TelemetryEvent(
        event_id=_make_event_id(seed, window_index, seq, source_service, event_name),
        timestamp=_iso_utc(ts),
        window_start=_iso_utc(window_dt),
        window_index=window_index,
        source_service=source_service,
        event_name=event_name,
        resource_arn=resource_arn,
        principal_arn=principal_arn,
        source_ip=source_ip,
        status_code=status_code,
        error_code=error_code,
        error_message=error_message,
        latency_ms=round(max(1.0, latency_ms), 2),
        estimated_cost_usd=round(max(0.0, estimated_cost_usd), 7),
        is_injected_fault=is_injected_fault,
        fault_scenario=fault_scenario,
    )


def generate_telemetry(
    seed: int = 42,
    num_windows: int = 72,
    inject_faults: bool = True,
) -> list[TelemetryEvent]:
    """Generate deterministic 5-minute AWS telemetry events.

    Args:
        seed: PRNG seed controlling event counts, jitter, and event IDs.
        num_windows: Number of 5-minute windows (default 72 = 6 hours).
        inject_faults: When True, inject the three benchmark incident scenarios.

    Returns:
        Chronologically ordered list of ``TelemetryEvent`` records.
    """
    if num_windows <= 0:
        raise ValueError("num_windows must be a positive integer")

    rng = random.Random(seed)
    events: list[TelemetryEvent] = []

    for w_idx in range(num_windows):
        window_dt = START_TIME_UTC + timedelta(seconds=w_idx * WINDOW_SECONDS)
        window_events: list[TelemetryEvent] = []
        seq = 0

        # Normal API Gateway traffic
        api_count = rng.randint(32, 38)
        for _ in range(api_count):
            client_ip = rng.choice(NORMAL_CLIENT_IPS)
            # Rare benign single 503 noise well below alert thresholds
            is_benign_err = rng.random() < 0.008
            window_events.append(
                _build_event(
                    seed=seed,
                    rng=rng,
                    window_index=w_idx,
                    window_dt=window_dt,
                    seq=seq,
                    source_service="apigateway",
                    event_name="ApiRequest",
                    resource_arn=API_RESOURCE_ARN,
                    principal_arn=INGEST_ROLE_ARN,
                    source_ip=client_ip,
                    status_code=503 if is_benign_err else 200,
                    error_code="ServiceUnavailableException" if is_benign_err else None,
                    error_message=(
                        "Transient upstream connection reset during rollout"
                        if is_benign_err
                        else None
                    ),
                    latency_ms=rng.gauss(46.0, 11.0),
                    estimated_cost_usd=0.0000035,
                    is_injected_fault=False,
                    fault_scenario=None,
                )
            )
            seq += 1

        # Normal Lambda invocations
        lambda_count = rng.randint(16, 22)
        for _ in range(lambda_count):
            is_benign_throttle = rng.random() < 0.005
            window_events.append(
                _build_event(
                    seed=seed,
                    rng=rng,
                    window_index=w_idx,
                    window_dt=window_dt,
                    seq=seq,
                    source_service="lambda",
                    event_name="Invoke",
                    resource_arn=LAMBDA_ARN,
                    principal_arn=INGEST_ROLE_ARN,
                    source_ip="10.0.0.5",
                    status_code=429 if is_benign_throttle else 200,
                    error_code="TooManyRequestsException" if is_benign_throttle else None,
                    error_message=(
                        "Brief burst exceeded soft concurrency ceiling"
                        if is_benign_throttle
                        else None
                    ),
                    latency_ms=25.0 if is_benign_throttle else rng.gauss(182.0, 38.0),
                    estimated_cost_usd=0.000001 if is_benign_throttle else 0.000025,
                    is_injected_fault=False,
                    fault_scenario=None,
                )
            )
            seq += 1

        # Normal S3 + KMS data-plane operations
        storage_count = rng.randint(14, 18)
        for idx in range(storage_count):
            use_kms = idx % 3 == 0
            source_service = "kms" if use_kms else "s3"
            event_name = "GenerateDataKey" if use_kms else rng.choice(("PutObject", "GetObject"))
            resource_arn = (
                KMS_KEY_ARN
                if use_kms
                else f"arn:aws:s3:::{S3_BUCKET}/bronze/dt=2026-01-15/part-{w_idx:03d}.jsonl"
            )
            is_benign_denied = rng.random() < 0.004
            window_events.append(
                _build_event(
                    seed=seed,
                    rng=rng,
                    window_index=w_idx,
                    window_dt=window_dt,
                    seq=seq,
                    source_service=source_service,
                    event_name=event_name,
                    resource_arn=resource_arn,
                    principal_arn=INGEST_ROLE_ARN,
                    source_ip="10.0.0.8",
                    status_code=403 if is_benign_denied else 200,
                    error_code="AccessDenied" if is_benign_denied else None,
                    error_message=(
                        "Single stale object-version check rejected" if is_benign_denied else None
                    ),
                    latency_ms=rng.gauss(34.0, 9.0),
                    estimated_cost_usd=0.000005,
                    is_injected_fault=False,
                    fault_scenario=None,
                )
            )
            seq += 1

        # Inject fault scenario if active for this window
        scenario = _active_scenario(w_idx, num_windows, inject_faults)
        if scenario == "iam_kms_s3_access_denied":
            for _ in range(rng.randint(12, 18)):
                window_events.append(
                    _build_event(
                        seed=seed,
                        rng=rng,
                        window_index=w_idx,
                        window_dt=window_dt,
                        seq=seq,
                        source_service="kms",
                        event_name="GenerateDataKey",
                        resource_arn=KMS_KEY_ARN,
                        principal_arn=INGEST_ROLE_ARN,
                        source_ip="10.0.0.8",
                        status_code=403,
                        error_code="KMS.AccessDeniedException",
                        error_message=(
                            f"User: {INGEST_ROLE_ARN} is not authorized to perform: "
                            f"kms:GenerateDataKey on resource: {KMS_KEY_ARN} "
                            "because no key policy allows the kms:GenerateDataKey action"
                        ),
                        latency_ms=rng.gauss(22.0, 5.0),
                        estimated_cost_usd=0.000003,
                        is_injected_fault=True,
                        fault_scenario=scenario,
                    )
                )
                seq += 1
            for _ in range(rng.randint(10, 15)):
                window_events.append(
                    _build_event(
                        seed=seed,
                        rng=rng,
                        window_index=w_idx,
                        window_dt=window_dt,
                        seq=seq,
                        source_service="s3",
                        event_name="PutObject",
                        resource_arn=(
                            f"arn:aws:s3:::{S3_BUCKET}/bronze/dt=2026-01-15/"
                            f"batch-{w_idx:03d}-{seq}.jsonl"
                        ),
                        principal_arn=INGEST_ROLE_ARN,
                        source_ip="10.0.0.8",
                        status_code=403,
                        error_code="AccessDenied",
                        error_message=(
                            "Access Denied: explicit deny or missing KMS key policy grant "
                            "for SSE-KMS encryption on PutObject"
                        ),
                        latency_ms=rng.gauss(28.0, 7.0),
                        estimated_cost_usd=0.000005,
                        is_injected_fault=True,
                        fault_scenario=scenario,
                    )
                )
                seq += 1

        elif scenario == "lambda_timeout_throttle":
            for _ in range(rng.randint(12, 16)):
                window_events.append(
                    _build_event(
                        seed=seed,
                        rng=rng,
                        window_index=w_idx,
                        window_dt=window_dt,
                        seq=seq,
                        source_service="lambda",
                        event_name="Invoke",
                        resource_arn=LAMBDA_ARN,
                        principal_arn=INGEST_ROLE_ARN,
                        source_ip="10.0.0.5",
                        status_code=504,
                        error_code="Task.TimedOut",
                        error_message=(
                            "Task timed out after 30.00 seconds waiting on downstream enrich API"
                        ),
                        latency_ms=rng.uniform(29850.0, 30150.0),
                        estimated_cost_usd=0.0005,
                        is_injected_fault=True,
                        fault_scenario=scenario,
                    )
                )
                seq += 1
            for _ in range(rng.randint(14, 20)):
                window_events.append(
                    _build_event(
                        seed=seed,
                        rng=rng,
                        window_index=w_idx,
                        window_dt=window_dt,
                        seq=seq,
                        source_service="lambda",
                        event_name="Invoke",
                        resource_arn=LAMBDA_ARN,
                        principal_arn=INGEST_ROLE_ARN,
                        source_ip="10.0.0.5",
                        status_code=429,
                        error_code="TooManyRequestsException",
                        error_message=(
                            "Rate Exceeded: reserved concurrency limit (10) exhausted "
                            "by long-running timed-out executions"
                        ),
                        latency_ms=rng.uniform(14.0, 42.0),
                        estimated_cost_usd=0.000001,
                        is_injected_fault=True,
                        fault_scenario=scenario,
                    )
                )
                seq += 1

        elif scenario == "api_burst_cost_anomaly":
            burst_count = rng.randint(180, 240)
            for _ in range(burst_count):
                is_503 = rng.random() < 0.60
                window_events.append(
                    _build_event(
                        seed=seed,
                        rng=rng,
                        window_index=w_idx,
                        window_dt=window_dt,
                        seq=seq,
                        source_service="apigateway",
                        event_name="ApiRequest",
                        resource_arn=API_RESOURCE_ARN,
                        principal_arn=PARTNER_CLIENT_ROLE_ARN,
                        source_ip=RETRY_STORM_IP,
                        status_code=503 if is_503 else 200,
                        error_code="ServiceUnavailableException" if is_503 else None,
                        error_message=(
                            f"Retry storm from {RETRY_STORM_IP} saturated backend capacity"
                            if is_503
                            else None
                        ),
                        latency_ms=(
                            rng.uniform(900.0, 2400.0) if is_503 else rng.uniform(350.0, 950.0)
                        ),
                        estimated_cost_usd=0.00025,
                        is_injected_fault=True,
                        fault_scenario=scenario,
                    )
                )
                seq += 1

        window_events.sort(key=lambda e: (e.timestamp, e.event_id))
        events.extend(window_events)

    return events


def write_events_jsonl(events: list[TelemetryEvent], path: Path) -> Path:
    """Serialize telemetry events as UTF-8 JSON Lines."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        for event in events:
            fh.write(json.dumps(event.to_dict(), sort_keys=True) + "\n")
    return path


def read_events_jsonl(path: Path) -> list[TelemetryEvent]:
    """Load and validate telemetry events from a UTF-8 JSON Lines file."""
    events: list[TelemetryEvent] = []
    with path.open("r", encoding="utf-8") as fh:
        for line_no, line in enumerate(fh, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                parsed = json.loads(stripped)
                events.append(TelemetryEvent.from_dict(parsed))
            except (json.JSONDecodeError, ValueError, TypeError, KeyError, OverflowError) as exc:
                raise ValueError(f"{path}:{line_no}: invalid telemetry event: {exc}") from exc
    return events
