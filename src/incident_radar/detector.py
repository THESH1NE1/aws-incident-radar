"""Dual statistical anomaly detector: Trailing Rolling Z-score + EWMA control chart."""

from __future__ import annotations

import math
import statistics
from collections import deque

from incident_radar.models import (
    DetectorConfig,
    DetectorEvaluation,
    MetricAlert,
    MetricSpec,
    MetricWindow,
)

METRIC_SPECS: tuple[MetricSpec, ...] = (
    MetricSpec(
        metric_name="access_denied_count",
        domain="iam_kms_s3",
        min_std=0.5,
        min_abs_threshold=5.0,
        unit="count",
    ),
    MetricSpec(
        metric_name="throttle_count",
        domain="lambda_compute",
        min_std=0.5,
        min_abs_threshold=5.0,
        unit="count",
    ),
    MetricSpec(
        metric_name="timeout_count",
        domain="lambda_compute",
        min_std=0.5,
        min_abs_threshold=4.0,
        unit="count",
    ),
    MetricSpec(
        metric_name="http_503_count",
        domain="api_cost",
        min_std=0.8,
        min_abs_threshold=10.0,
        unit="count",
    ),
    MetricSpec(
        metric_name="estimated_cost_usd",
        domain="cross_cutting",
        min_std=0.0005,
        min_abs_threshold=0.005,
        unit="usd",
    ),
    MetricSpec(
        metric_name="p95_latency_ms",
        domain="cross_cutting",
        min_std=35.0,
        min_abs_threshold=600.0,
        unit="ms",
    ),
    MetricSpec(
        metric_name="error_rate",
        domain="cross_cutting",
        min_std=0.015,
        min_abs_threshold=0.08,
        unit="ratio",
    ),
)


def _safe_stdev(values: deque[float]) -> float:
    if len(values) < 2:
        return 0.0
    return float(statistics.stdev(values))


def detect_anomalies(
    windows: list[MetricWindow],
    config: DetectorConfig | None = None,
) -> tuple[list[MetricAlert], DetectorEvaluation]:
    """Detect upward anomalies across Gold metric windows without baseline poisoning.

    Uses two complementary one-sided statistical control rules:
      1. Trailing Rolling Z-score: ``(x - mu_0) / sigma_0 > z_threshold``
      2. One-sided EWMA control chart:
         ``Z_t = lambda * x_t + (1 - lambda) * Z_{t-1}``
         ``UCL = mu_0 + L * sigma_0 * sqrt(lambda / (2 - lambda))``

    When a window triggers an alert for a metric, the anomalous observation is NOT
    appended to ``clean_history`` and does NOT overwrite ``ewma_state`` to avoid
    baseline poisoning and post-recovery tail false positives.
    """
    cfg = config or DetectorConfig()
    if not (0.0 < cfg.ewma_lambda <= 1.0):
        raise ValueError("ewma_lambda must be in (0, 1]")
    if cfg.warmup_windows < 2:
        raise ValueError("warmup_windows must be >= 2")

    ordered = sorted(windows, key=lambda w: w.window_index)
    ewma_factor = math.sqrt(cfg.ewma_lambda / (2.0 - cfg.ewma_lambda))

    histories: dict[str, deque[float]] = {
        spec.metric_name: deque(maxlen=cfg.rolling_window) for spec in METRIC_SPECS
    }
    ewma_states: dict[str, float] = {}
    alerts: list[MetricAlert] = []
    alerted_window_set: set[int] = set()

    for pos, window in enumerate(ordered):
        if pos < cfg.warmup_windows:
            for spec in METRIC_SPECS:
                val = float(getattr(window, spec.metric_name))
                histories[spec.metric_name].append(val)
            if pos == cfg.warmup_windows - 1:
                for spec in METRIC_SPECS:
                    ewma_states[spec.metric_name] = statistics.mean(histories[spec.metric_name])
            continue

        for spec in METRIC_SPECS:
            val = float(getattr(window, spec.metric_name))
            history = histories[spec.metric_name]
            mu_0 = float(statistics.mean(history))
            sigma_0 = max(_safe_stdev(history), spec.min_std)
            z_score = (val - mu_0) / sigma_0

            prev_ewma = ewma_states.get(spec.metric_name, mu_0)
            cand_ewma = cfg.ewma_lambda * val + (1.0 - cfg.ewma_lambda) * prev_ewma
            ewma_ucl = mu_0 + cfg.ewma_l * sigma_0 * ewma_factor

            triggered: list[str] = []
            if val >= spec.min_abs_threshold and z_score > cfg.z_threshold:
                triggered.append("rolling_zscore")
            if val >= spec.min_abs_threshold and cand_ewma > ewma_ucl:
                triggered.append("ewma")

            if triggered:
                alerted_window_set.add(window.window_index)
                alerts.append(
                    MetricAlert(
                        window_index=window.window_index,
                        window_start=window.window_start,
                        metric_name=spec.metric_name,
                        domain=spec.domain,
                        observed_value=round(val, 6),
                        baseline_mean=round(mu_0, 6),
                        baseline_std=round(sigma_0, 6),
                        z_score=round(z_score, 3),
                        ewma_value=round(cand_ewma, 6),
                        ewma_ucl=round(ewma_ucl, 6),
                        triggered_by=tuple(triggered),
                    )
                )
            else:
                # Only clean observations update the rolling baseline and EWMA state
                history.append(val)
                ewma_states[spec.metric_name] = cand_ewma

    # Offline evaluation strictly on post-warmup windows
    eval_slice = ordered[cfg.warmup_windows :]
    tp = fp = fn = tn = 0
    for window in eval_slice:
        predicted = window.window_index in alerted_window_set
        actual = window.ground_truth_fault
        if predicted and actual:
            tp += 1
        elif predicted and not actual:
            fp += 1
        elif not predicted and actual:
            fn += 1
        else:
            tn += 1

    precision = round(tp / (tp + fp), 4) if (tp + fp) else 0.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) else 0.0
    f1 = round((2 * precision * recall) / (precision + recall), 4) if (precision + recall) else 0.0
    fpr = round(fp / (fp + tn), 4) if (fp + tn) else 0.0

    evaluation = DetectorEvaluation(
        evaluated_windows=len(eval_slice),
        warmup_windows=min(cfg.warmup_windows, len(ordered)),
        tp=tp,
        fp=fp,
        fn=fn,
        tn=tn,
        precision=precision,
        recall=recall,
        f1=f1,
        fpr=fpr,
        alerted_windows=tuple(sorted(alerted_window_set)),
    )
    return alerts, evaluation
