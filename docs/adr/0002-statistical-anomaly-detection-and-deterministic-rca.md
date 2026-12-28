# ADR-0002: Pair Trailing Rolling Z-Score + EWMA with Deterministic Domain RCA

## Status

Accepted (2026-12-28)

## Context

Cloud observability streams exhibit two distinct failure shapes:
1. **Abrupt step spikes** (e.g., broken KMS key policy causing immediate HTTP `403` bursts, or single-client retry storms).
2. **Sustained shifts / drifting queues** (e.g., gradually saturating Lambda concurrency).

Additionally, classic naive rolling detectors suffer from two operational bugs:
- **Baseline poisoning**: If anomalous windows are fed back into the rolling mean/std, the detector adapts to the outage and stops alerting mid-incident (or misses follow-on failures).
- **Zero-variance false positives**: For sparse error counts (baseline mostly `0`), a single benign `AccessDenied` event divides by `sigma ≈ 0` and triggers noisy pages.

Finally, LLM-based RCA introduces non-determinism, API costs, hallucinated IAM policies, and external credentials—none of which belong in a deterministic, zero-cost incident triage core.

## Decision Drivers

- Explainable, auditable math aligned with Statistical Process Control (SPC) principles.
- High recall on sustained multi-window incidents without post-recovery tail false positives.
- Near-zero false positive rate on clean baseline traffic containing sparse transient noise.
- Deterministic, least-privilege remediation artifacts (never hallucinating wildcard `*` IAM grants).

## Considered Options

### Option 1: Dual One-Sided Trailing Rolling Z-Score + EWMA + Deterministic RCA — Chosen
- **Pros**:
  - Rolling Z-score (`z > 3.5`) responds immediately to acute spikes.
  - One-sided EWMA (`lambda = 0.25`, `L = 3.0`, `UCL = mu_0 + L * sigma_0 * sqrt(lambda / (2 - lambda))`) catches sustained shifts smoothly.
  - **Anti-poisoning guard**: Alerted windows neither enter `clean_history` nor overwrite `ewma_state`, keeping baselines honest during outages and eliminating post-recovery EWMA tail false positives.
  - **Sparse-count guardrails**: Per-metric `min_std` floor and `min_abs_threshold` ignore isolated benign 1-event blips.
  - Deterministic domain-correlation groups cross-cutting signals (`error_rate`, `p95_latency_ms`, `estimated_cost_usd`) onto the active root domain (so Lambda timeout cost spikes attach to `INC-002` rather than spawning a misleading standalone cost incident).
- **Cons**:
  - Fixed trailing window (`12` windows = 1 hour) does not model diurnal/weekly seasonality yet.
  - Deterministic RCA templates only cover explicitly modeled failure domains (`iam_kms_s3`, `lambda_compute`, `api_cost`).

### Option 2: Unsupervised ML (Isolation Forest / Prophet)
- **Pros**: Can model complex seasonality or multivariate interactions.
- **Cons**: Requires third-party scientific libraries, adds tuning opacity, and performs poorly on short 6-hour (72-window) streams without historical training data.

### Option 3: Static CloudWatch Thresholds Only
- **Pros**: Trivial to configure.
- **Cons**: Breaks when traffic volume scales across environments and cannot adapt to changing baseline latency or cost levels.

### Option 4: LLM-Generated RCA
- **Pros**: Flexible prose for unknown incidents.
- **Cons**: Non-deterministic, requires paid API keys, and risks generating overly permissive IAM/KMS remediation snippets.

## Decision

Adopt the **dual one-sided Trailing Rolling Z-score + EWMA control chart** with anti-baseline-poisoning and sparse-count guardrails, followed by **deterministic domain-grouped RCA** backed by real Silver-layer SQLite evidence rows and version-controlled runbooks.

## Consequences

### Positive
- Achieved `Precision = 1.0000`, `Recall = 1.0000`, `F1 = 1.0000`, `FPR = 0.0000` (`TP=18, FP=0, FN=0, TN=42`) across 5 tested random seeds (`1, 7, 42, 123, 2026`) on the 6-hour synthetic benchmark.
- Achieved `FP = 0`, `FPR = 0.0000` on all 5 corresponding pure-baseline runs.
- Every remediation policy snippet is reproducible, peer-reviewable, and free of wildcard actions (`*`).

### Negative
- **Benchmark caveat (must disclose honestly)**: Perfect `1.0000` F1 on synthetic fault injections demonstrates pipeline and math correctness—not real-world production accuracy. Real AWS telemetry has diurnal cycles, deployments, partial degradations, and multi-root-cause overlaps that require seasonal decomposition (e.g., STL/SARIMA) and longer tuning horizons.
- Unmodeled fault domains default to `lambda_compute` fallback grouping rather than dynamic clustering.

## Related Decisions

- [ADR-0001](0001-sqlite-local-medallion-and-aws-migration.md) — SQLite local Medallion pipeline and AWS migration path
