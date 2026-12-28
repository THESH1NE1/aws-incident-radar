"""Command-line interface for aws-incident-radar."""

from __future__ import annotations

import argparse
import sqlite3
import sys
import time
from pathlib import Path

from incident_radar.detector import detect_anomalies
from incident_radar.generator import generate_telemetry, read_events_jsonl, write_events_jsonl
from incident_radar.models import DetectorConfig
from incident_radar.pipeline import run_medallion_pipeline
from incident_radar.rca import build_incidents
from incident_radar.reporter import write_reports


def build_parser() -> argparse.ArgumentParser:
    """Create the top-level CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="incident-radar",
        description=(
            "Zero-cost local AWS telemetry Medallion pipeline, statistical anomaly "
            "detector (Rolling Z-score + EWMA), and deterministic RCA reporter."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    gen = subparsers.add_parser(
        "generate",
        help="Generate deterministic synthetic AWS telemetry JSONL.",
    )
    gen.add_argument(
        "--output",
        type=Path,
        default=Path("artifacts/telemetry.jsonl"),
        help="Output JSONL file path (default: artifacts/telemetry.jsonl).",
    )
    gen.add_argument("--seed", type=int, default=42, help="PRNG seed (default: 42).")
    gen.add_argument(
        "--windows",
        type=int,
        default=72,
        help="Number of 5-minute windows (default: 72 = 6 hours).",
    )
    gen.add_argument(
        "--no-faults",
        action="store_true",
        help="Generate clean baseline telemetry without injected incidents.",
    )

    run = subparsers.add_parser(
        "run",
        help="Run Medallion pipeline, anomaly detection, RCA, and report generation.",
    )
    run.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Optional input JSONL file. If omitted, synthetic telemetry is generated.",
    )
    run.add_argument(
        "--output-dir",
        type=Path,
        default=Path("artifacts/run"),
        help="Directory for generated reports and default SQLite database.",
    )
    run.add_argument(
        "--db",
        type=Path,
        default=None,
        help="SQLite database path (default: <output-dir>/incident_radar.db).",
    )
    run.add_argument("--seed", type=int, default=42, help="PRNG seed (default: 42).")
    run.add_argument(
        "--windows",
        type=int,
        default=72,
        help="Number of 5-minute windows when generating (default: 72).",
    )
    run.add_argument(
        "--no-faults",
        action="store_true",
        help="Run against clean baseline telemetry without injected incidents.",
    )
    run.add_argument(
        "--z-threshold",
        type=float,
        default=3.5,
        help="One-sided Rolling Z-score threshold (default: 3.5).",
    )
    run.add_argument(
        "--ewma-lambda",
        type=float,
        default=0.25,
        help="EWMA smoothing parameter lambda in (0, 1] (default: 0.25).",
    )
    run.add_argument(
        "--ewma-l",
        type=float,
        default=3.0,
        help="EWMA control limit multiplier L (default: 3.0).",
    )
    return parser


def _cmd_generate(args: argparse.Namespace) -> int:
    events = generate_telemetry(
        seed=args.seed,
        num_windows=args.windows,
        inject_faults=not args.no_faults,
    )
    out_path = write_events_jsonl(events, args.output)
    mode = "baseline" if args.no_faults else "fault_injected"
    print(f"Generated {len(events)} events ({mode}, seed={args.seed}, windows={args.windows})")
    print(f"Output: {out_path}")
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    started = time.perf_counter()
    output_dir: Path = args.output_dir

    # Load and validate input BEFORE removing any existing default DB so
    # malformed or missing input never destroys prior run artifacts.
    if args.input is not None:
        events = read_events_jsonl(args.input)
        mode = f"file:{args.input}"
    else:
        events = generate_telemetry(
            seed=args.seed,
            num_windows=args.windows,
            inject_faults=not args.no_faults,
        )
        mode = "baseline" if args.no_faults else "fault_injected"

    if args.db is not None:
        db_path: Path = args.db
    else:
        # Reset the default per-output-dir DB so reusing an output directory never
        # mixes stale runs (pass --db explicitly to accumulate / test idempotency).
        db_path = output_dir / "incident_radar.db"
        for stale in (db_path, Path(f"{db_path}-wal"), Path(f"{db_path}-shm")):
            if stale.exists():
                stale.unlink()

    config = DetectorConfig(
        z_threshold=args.z_threshold,
        ewma_lambda=args.ewma_lambda,
        ewma_l=args.ewma_l,
    )
    windows, stats = run_medallion_pipeline(events, db_path)
    alerts, evaluation = detect_anomalies(windows, config=config)
    incidents = build_incidents(windows, alerts, db_path)
    runtime_ms = (time.perf_counter() - started) * 1000.0

    metadata = {
        "mode": mode,
        "seed": args.seed if args.input is None else None,
        "num_windows": len(windows),
        "detector_config": config.to_dict(),
        "runtime_ms": round(runtime_ms, 2),
    }
    paths = write_reports(
        output_dir=output_dir,
        metadata=metadata,
        stats=stats,
        windows=windows,
        alerts=alerts,
        evaluation=evaluation,
        incidents=incidents,
    )

    inc_ids = ", ".join(inc.incident_id for inc in incidents) if incidents else "none"
    print(
        f"Run complete ({mode}) in {runtime_ms:.1f} ms | "
        f"Bronze={stats.bronze_total} (+{stats.bronze_inserted}), "
        f"Silver={stats.silver_total}, Gold={stats.gold_windows} windows"
    )
    print(
        f"Eval: TP={evaluation.tp} FP={evaluation.fp} FN={evaluation.fn} TN={evaluation.tn} | "
        f"Precision={evaluation.precision:.4f} Recall={evaluation.recall:.4f} "
        f"F1={evaluation.f1:.4f} FPR={evaluation.fpr:.4f}"
    )
    print(f"Incidents ({len(incidents)}): {inc_ids}")
    print(f"Reports: {paths['json']}, {paths['markdown']}, {paths['html']}")
    return 0


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for `incident-radar` and `python -m incident_radar`."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "generate":
            return _cmd_generate(args)
        if args.command == "run":
            return _cmd_run(args)
    except (ValueError, FileNotFoundError, OSError, sqlite3.Error) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    return 1
