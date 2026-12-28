"""Idempotent SQLite Medallion pipeline (Bronze -> Silver -> Gold)."""

from __future__ import annotations

import json
import math
import sqlite3
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from incident_radar.models import MetricWindow, PipelineStats, TelemetryEvent, validate_event

ACCESS_DENIED_CODES = frozenset({"AccessDenied", "KMS.AccessDeniedException"})
THROTTLE_CODES = frozenset({"TooManyRequestsException", "ThrottlingException"})
TIMEOUT_CODES = frozenset({"Task.TimedOut", "TimeoutException"})
HTTP_503_CODES = frozenset({"ServiceUnavailableException"})

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS bronze_events (
    event_id TEXT PRIMARY KEY,
    ingested_at TEXT NOT NULL,
    raw_payload TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS silver_events (
    event_id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    window_start TEXT NOT NULL,
    window_index INTEGER NOT NULL,
    source_service TEXT NOT NULL,
    event_name TEXT NOT NULL,
    resource_arn TEXT NOT NULL,
    principal_arn TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    is_error INTEGER NOT NULL,
    error_code TEXT,
    error_message TEXT,
    latency_ms REAL NOT NULL,
    estimated_cost_usd REAL NOT NULL,
    is_injected_fault INTEGER NOT NULL,
    fault_scenario TEXT
);

CREATE INDEX IF NOT EXISTS idx_silver_window_index
    ON silver_events (window_index);
CREATE INDEX IF NOT EXISTS idx_silver_error_code
    ON silver_events (error_code);
CREATE INDEX IF NOT EXISTS idx_silver_service_error
    ON silver_events (source_service, is_error);

CREATE TABLE IF NOT EXISTS gold_metric_windows (
    window_index INTEGER PRIMARY KEY,
    window_start TEXT NOT NULL,
    total_events INTEGER NOT NULL,
    error_events INTEGER NOT NULL,
    error_rate REAL NOT NULL,
    access_denied_count INTEGER NOT NULL,
    throttle_count INTEGER NOT NULL,
    timeout_count INTEGER NOT NULL,
    http_503_count INTEGER NOT NULL,
    avg_latency_ms REAL NOT NULL,
    p95_latency_ms REAL NOT NULL,
    estimated_cost_usd REAL NOT NULL,
    ground_truth_fault INTEGER NOT NULL,
    ground_truth_scenario TEXT
);
"""


def _nearest_rank_p95(values: list[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = min(len(ordered) - 1, max(0, math.ceil(0.95 * len(ordered)) - 1))
    return ordered[rank]


def run_medallion_pipeline(
    events: list[TelemetryEvent],
    db_path: Path,
) -> tuple[list[MetricWindow], PipelineStats]:
    """Ingest events idempotently into SQLite Bronze/Silver/Gold tables.

    Re-running the same events against the same SQLite database inserts zero
    duplicate Bronze rows and rebuilds Silver and Gold deterministically.
    """
    db_path.parent.mkdir(parents=True, exist_ok=True)
    ingested_at = datetime.now(UTC).isoformat().replace("+00:00", "Z")

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        conn.executescript(SCHEMA_SQL)

        # Validate all input events before opening any write transaction so a
        # malformed payload can never commit partial Bronze rows and poison the DB.
        bronze_rows = [
            (
                event.event_id,
                ingested_at,
                json.dumps(validate_event(event).to_dict(), sort_keys=True, allow_nan=False),
            )
            for event in events
        ]

        # Run Bronze -> Silver -> Gold inside a single atomic transaction
        with conn:
            before_changes = conn.total_changes
            conn.executemany(
                """
                INSERT OR IGNORE INTO bronze_events (event_id, ingested_at, raw_payload)
                VALUES (?, ?, ?)
                """,
                bronze_rows,
            )
            bronze_inserted = conn.total_changes - before_changes

            # Transform Bronze -> Silver deterministically
            silver_rows: list[tuple[Any, ...]] = []
            cursor = conn.execute("SELECT raw_payload FROM bronze_events ORDER BY event_id")
            for row in cursor:
                ev = TelemetryEvent.from_dict(json.loads(row["raw_payload"]))
                is_error = 1 if (ev.status_code >= 400 or ev.error_code is not None) else 0
                silver_rows.append(
                    (
                        ev.event_id,
                        ev.timestamp,
                        ev.window_start,
                        ev.window_index,
                        ev.source_service,
                        ev.event_name,
                        ev.resource_arn,
                        ev.principal_arn,
                        ev.source_ip,
                        ev.status_code,
                        is_error,
                        ev.error_code,
                        ev.error_message,
                        ev.latency_ms,
                        ev.estimated_cost_usd,
                        1 if ev.is_injected_fault else 0,
                        ev.fault_scenario,
                    )
                )

            conn.executemany(
                """
                INSERT OR REPLACE INTO silver_events (
                    event_id, timestamp, window_start, window_index, source_service,
                    event_name, resource_arn, principal_arn, source_ip, status_code,
                    is_error, error_code, error_message, latency_ms, estimated_cost_usd,
                    is_injected_fault, fault_scenario
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                silver_rows,
            )

        # Aggregate Silver -> Gold 5-minute metric windows
        grouped: dict[int, list[sqlite3.Row]] = defaultdict(list)
        for row in conn.execute("SELECT * FROM silver_events ORDER BY window_index, timestamp"):
            grouped[int(row["window_index"])].append(row)

        gold_rows: list[tuple[Any, ...]] = []
        windows: list[MetricWindow] = []
        for w_idx in sorted(grouped.keys()):
            rows = grouped[w_idx]
            window_start = str(rows[0]["window_start"])
            total_events = len(rows)
            error_events = sum(int(r["is_error"]) for r in rows)
            error_rate = round(error_events / total_events, 6) if total_events else 0.0
            access_denied_count = sum(1 for r in rows if r["error_code"] in ACCESS_DENIED_CODES)
            throttle_count = sum(1 for r in rows if r["error_code"] in THROTTLE_CODES)
            timeout_count = sum(1 for r in rows if r["error_code"] in TIMEOUT_CODES)
            http_503_count = sum(
                1 for r in rows if r["status_code"] == 503 or r["error_code"] in HTTP_503_CODES
            )
            latencies = [float(r["latency_ms"]) for r in rows]
            avg_latency_ms = round(sum(latencies) / total_events, 2) if total_events else 0.0
            p95_latency_ms = round(_nearest_rank_p95(latencies), 2)
            estimated_cost_usd = round(sum(float(r["estimated_cost_usd"]) for r in rows), 6)

            scenarios = [str(r["fault_scenario"]) for r in rows if r["fault_scenario"]]
            ground_truth_fault = any(int(r["is_injected_fault"]) == 1 for r in rows)
            ground_truth_scenario = scenarios[0] if scenarios else None

            gold_rows.append(
                (
                    w_idx,
                    window_start,
                    total_events,
                    error_events,
                    error_rate,
                    access_denied_count,
                    throttle_count,
                    timeout_count,
                    http_503_count,
                    avg_latency_ms,
                    p95_latency_ms,
                    estimated_cost_usd,
                    1 if ground_truth_fault else 0,
                    ground_truth_scenario,
                )
            )
            windows.append(
                MetricWindow(
                    window_index=w_idx,
                    window_start=window_start,
                    total_events=total_events,
                    error_events=error_events,
                    error_rate=error_rate,
                    access_denied_count=access_denied_count,
                    throttle_count=throttle_count,
                    timeout_count=timeout_count,
                    http_503_count=http_503_count,
                    avg_latency_ms=avg_latency_ms,
                    p95_latency_ms=p95_latency_ms,
                    estimated_cost_usd=estimated_cost_usd,
                    ground_truth_fault=ground_truth_fault,
                    ground_truth_scenario=ground_truth_scenario,
                )
            )

        with conn:
            conn.execute("DELETE FROM gold_metric_windows")
            conn.executemany(
                """
                INSERT INTO gold_metric_windows (
                    window_index, window_start, total_events, error_events, error_rate,
                    access_denied_count, throttle_count, timeout_count, http_503_count,
                    avg_latency_ms, p95_latency_ms, estimated_cost_usd,
                    ground_truth_fault, ground_truth_scenario
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                gold_rows,
            )

        bronze_total = int(conn.execute("SELECT COUNT(*) FROM bronze_events").fetchone()[0])
        silver_total = int(conn.execute("SELECT COUNT(*) FROM silver_events").fetchone()[0])
        gold_total = int(conn.execute("SELECT COUNT(*) FROM gold_metric_windows").fetchone()[0])
    finally:
        conn.close()

    db_size_bytes = db_path.stat().st_size if db_path.exists() else 0
    stats = PipelineStats(
        input_events=len(events),
        bronze_inserted=bronze_inserted,
        bronze_total=bronze_total,
        silver_total=silver_total,
        gold_windows=gold_total,
        db_path=str(db_path),
        db_size_bytes=db_size_bytes,
    )
    return windows, stats


def fetch_silver_evidence(
    db_path: Path,
    start_window: int,
    end_window: int,
    error_codes: list[str],
    limit: int = 5,
) -> list[dict[str, Any]]:
    """Retrieve representative error events from the Silver table for RCA."""
    if not error_codes or limit <= 0:
        return []
    placeholders = ",".join("?" for _ in error_codes)
    query = (
        "SELECT event_id, timestamp, window_index, source_service, event_name, "
        "resource_arn, principal_arn, source_ip, status_code, error_code, "
        "error_message, latency_ms, estimated_cost_usd "
        "FROM silver_events "
        f"WHERE window_index BETWEEN ? AND ? AND error_code IN ({placeholders}) "
        "ORDER BY latency_ms DESC, timestamp ASC, event_id ASC "
        "LIMIT ?"
    )
    params: list[Any] = [start_window, end_window, *error_codes, limit]

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(query, params).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def fetch_silver_attribution(
    db_path: Path,
    start_window: int,
    end_window: int,
    error_codes: list[str],
) -> dict[str, Any]:
    """Aggregate caller and resource attribution across ALL errors in an episode."""
    empty: dict[str, Any] = {
        "total_errors": 0,
        "top_principal": None,
        "top_source_ip": None,
        "top_caller_count": 0,
        "top_caller_share": 0.0,
        "top_resource": None,
        "top_kms_resource": None,
        "top_s3_resource": None,
    }
    if not error_codes:
        return empty

    placeholders = ",".join("?" for _ in error_codes)
    where = f"window_index BETWEEN ? AND ? AND error_code IN ({placeholders})"
    params: list[Any] = [start_window, end_window, *error_codes]

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        total_row = conn.execute(
            f"SELECT COUNT(*) AS cnt FROM silver_events WHERE {where}",
            params,
        ).fetchone()
        total_errors = int(total_row["cnt"]) if total_row else 0
        if total_errors == 0:
            return empty

        caller_row = conn.execute(
            "SELECT principal_arn, source_ip, COUNT(*) AS cnt "
            f"FROM silver_events WHERE {where} "
            "GROUP BY principal_arn, source_ip "
            "ORDER BY cnt DESC, principal_arn ASC, source_ip ASC "
            "LIMIT 1",
            params,
        ).fetchone()
        res_row = conn.execute(
            "SELECT resource_arn, COUNT(*) AS cnt "
            f"FROM silver_events WHERE {where} "
            "GROUP BY resource_arn "
            "ORDER BY cnt DESC, resource_arn ASC "
            "LIMIT 1",
            params,
        ).fetchone()
        kms_row = conn.execute(
            "SELECT resource_arn, COUNT(*) AS cnt "
            f"FROM silver_events WHERE {where} AND resource_arn LIKE 'arn:aws:kms:%' "
            "GROUP BY resource_arn "
            "ORDER BY cnt DESC, resource_arn ASC "
            "LIMIT 1",
            params,
        ).fetchone()
        s3_row = conn.execute(
            "SELECT resource_arn, COUNT(*) AS cnt "
            f"FROM silver_events WHERE {where} AND resource_arn LIKE 'arn:aws:s3:::%' "
            "GROUP BY resource_arn "
            "ORDER BY cnt DESC, resource_arn ASC "
            "LIMIT 1",
            params,
        ).fetchone()
    finally:
        conn.close()

    top_caller_count = int(caller_row["cnt"]) if caller_row else 0
    return {
        "total_errors": total_errors,
        "top_principal": str(caller_row["principal_arn"]) if caller_row else None,
        "top_source_ip": str(caller_row["source_ip"]) if caller_row else None,
        "top_caller_count": top_caller_count,
        "top_caller_share": round(top_caller_count / total_errors, 4),
        "top_resource": str(res_row["resource_arn"]) if res_row else None,
        "top_kms_resource": str(kms_row["resource_arn"]) if kms_row else None,
        "top_s3_resource": str(s3_row["resource_arn"]) if s3_row else None,
    }
