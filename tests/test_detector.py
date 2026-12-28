"""Tests for dual Rolling Z-score + EWMA anomaly detection."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from incident_radar.detector import detect_anomalies
from incident_radar.generator import generate_telemetry
from incident_radar.models import DetectorConfig, MetricWindow
from incident_radar.pipeline import run_medallion_pipeline


def _make_window(
    idx: int,
    *,
    access_denied: int = 0,
    throttle: int = 0,
    timeout: int = 0,
    http_503: int = 0,
    cost: float = 0.0008,
    p95_ms: float = 200.0,
    err_rate: float = 0.0,
    fault: bool = False,
) -> MetricWindow:
    return MetricWindow(
        window_index=idx,
        window_start=f"2026-01-15T00:{(idx % 12) * 5:02d}:00Z",
        total_events=70,
        error_events=access_denied + throttle + timeout + http_503,
        error_rate=err_rate,
        access_denied_count=access_denied,
        throttle_count=throttle,
        timeout_count=timeout,
        http_503_count=http_503,
        avg_latency_ms=80.0,
        p95_latency_ms=p95_ms,
        estimated_cost_usd=cost,
        ground_truth_fault=fault,
        ground_truth_scenario="synthetic" if fault else None,
    )


class TestDetector(unittest.TestCase):
    def test_pure_baseline_low_fpr(self) -> None:
        events = generate_telemetry(seed=42, num_windows=72, inject_faults=False)
        with tempfile.TemporaryDirectory() as tmp:
            windows, _ = run_medallion_pipeline(events, Path(tmp) / "baseline.db")
        alerts, evaluation = detect_anomalies(windows)
        self.assertLessEqual(evaluation.fpr, 0.05)
        self.assertEqual(evaluation.tp, 0)
        self.assertEqual(evaluation.fn, 0)
        self.assertEqual(len(alerts), 0)

    def test_fault_injected_high_f1(self) -> None:
        events = generate_telemetry(seed=42, num_windows=72, inject_faults=True)
        with tempfile.TemporaryDirectory() as tmp:
            windows, _ = run_medallion_pipeline(events, Path(tmp) / "faults.db")
        _, evaluation = detect_anomalies(windows)
        self.assertGreaterEqual(evaluation.f1, 0.90)
        self.assertGreaterEqual(evaluation.recall, 0.95)
        self.assertLessEqual(evaluation.fpr, 0.05)

    def test_anti_baseline_poisoning_and_sparse_guard(self) -> None:
        windows = [_make_window(i) for i in range(12)]
        # Sparse single-event noise must NOT fire due to min_abs_threshold & min_std
        windows.append(_make_window(12, access_denied=1))
        # Sustained severe outage for 8 windows must keep alerting without poisoning baseline
        for i in range(13, 21):
            windows.append(_make_window(i, access_denied=20, err_rate=0.28, fault=True))
        # Clean recovery window immediately after outage must NOT trigger EWMA tail FP
        windows.append(_make_window(21, access_denied=0, err_rate=0.0, fault=False))

        _, evaluation = detect_anomalies(windows)
        self.assertEqual(evaluation.tp, 8)
        self.assertEqual(evaluation.fp, 0)
        self.assertEqual(evaluation.fn, 0)

    def test_invalid_config_raises(self) -> None:
        windows = [_make_window(i) for i in range(15)]
        with self.assertRaises(ValueError):
            detect_anomalies(windows, DetectorConfig(ewma_lambda=0.0))
        with self.assertRaises(ValueError):
            detect_anomalies(windows, DetectorConfig(warmup_windows=1))


if __name__ == "__main__":
    unittest.main()
