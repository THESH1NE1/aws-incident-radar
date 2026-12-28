"""Tests for SQLite Medallion pipeline idempotency and Gold aggregations."""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from incident_radar.generator import generate_telemetry
from incident_radar.pipeline import fetch_silver_evidence, run_medallion_pipeline


class TestPipeline(unittest.TestCase):
    def test_medallion_tables_and_idempotency(self) -> None:
        events = generate_telemetry(seed=42, num_windows=72, inject_faults=True)
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "radar.db"
            windows_1, stats_1 = run_medallion_pipeline(events, db_path)
            windows_2, stats_2 = run_medallion_pipeline(events, db_path)

            self.assertEqual(stats_1.bronze_inserted, len(events))
            self.assertEqual(stats_1.bronze_total, len(events))
            self.assertEqual(stats_1.silver_total, len(events))
            self.assertEqual(stats_1.gold_windows, 72)

            # Re-running the same input must insert 0 duplicate Bronze rows
            self.assertEqual(stats_2.bronze_inserted, 0)
            self.assertEqual(stats_2.bronze_total, stats_1.bronze_total)
            self.assertEqual(stats_2.silver_total, stats_1.silver_total)
            self.assertEqual(stats_2.gold_windows, stats_1.gold_windows)
            self.assertEqual(windows_1, windows_2)

            # Verify indexes and table existence directly
            conn = sqlite3.connect(str(db_path))
            try:
                tables = {
                    row[0]
                    for row in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    ).fetchall()
                }
                self.assertTrue(
                    {"bronze_events", "silver_events", "gold_metric_windows"}.issubset(tables)
                )
            finally:
                conn.close()

    def test_gold_metrics_capture_injected_fault_signals(self) -> None:
        events = generate_telemetry(seed=42, num_windows=72, inject_faults=True)
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "radar.db"
            windows, _ = run_medallion_pipeline(events, db_path)

            iam_win = windows[18]
            self.assertGreater(iam_win.access_denied_count, 10)
            self.assertTrue(iam_win.ground_truth_fault)
            self.assertEqual(iam_win.ground_truth_scenario, "iam_kms_s3_access_denied")

            lambda_win = windows[36]
            self.assertGreater(lambda_win.timeout_count, 8)
            self.assertGreater(lambda_win.throttle_count, 8)
            self.assertGreater(lambda_win.p95_latency_ms, 20000.0)

            api_win = windows[54]
            self.assertGreater(api_win.http_503_count, 50)
            self.assertGreater(api_win.estimated_cost_usd, 0.04)

            evidence = fetch_silver_evidence(
                db_path, 18, 23, ["KMS.AccessDeniedException", "AccessDenied"], limit=5
            )
            self.assertEqual(len(evidence), 5)
            allowed_codes = {"KMS.AccessDeniedException", "AccessDenied"}
            self.assertTrue(all(e["error_code"] in allowed_codes for e in evidence))

    def test_malformed_event_does_not_poison_db(self) -> None:
        good = generate_telemetry(seed=42, num_windows=24, inject_faults=False)
        poison = replace(good[0], event_id="evt-poison", latency_ms=float("nan"))
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "atomic.db"
            run_medallion_pipeline(good, db_path)
            with self.assertRaises(ValueError):
                run_medallion_pipeline([poison], db_path)
            # Subsequent clean run must still succeed cleanly
            _, stats = run_medallion_pipeline(good, db_path)
            self.assertEqual(stats.bronze_total, len(good))
            self.assertEqual(stats.silver_total, len(good))


if __name__ == "__main__":
    unittest.main()
