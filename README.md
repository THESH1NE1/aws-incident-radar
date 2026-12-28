# AWS Incident Radar

[![CI](https://github.com/THESH1NE1/aws-incident-radar/actions/workflows/ci.yml/badge.svg)](https://github.com/THESH1NE1/aws-incident-radar/actions/workflows/ci.yml)
[![Terraform](https://github.com/THESH1NE1/aws-incident-radar/actions/workflows/terraform.yml/badge.svg)](https://github.com/THESH1NE1/aws-incident-radar/actions/workflows/terraform.yml)
[![Docker](https://github.com/THESH1NE1/aws-incident-radar/actions/workflows/docker.yml/badge.svg)](https://github.com/THESH1NE1/aws-incident-radar/actions/workflows/docker.yml)

**Zero-cost, pure-Python AWS telemetry Medallion pipeline, statistical anomaly detector (Rolling Z-score + EWMA), and deterministic Root Cause Analysis (RCA) toolkit** — paired with hardened Docker packaging, modular Terraform (`>= 1.10`), and least-privilege GitHub Actions CI/CD.

> Built to bridge **Statistical Process Control (SPC)** with **AWS Cloud / Data / DevOps / Cloud Support engineering** — runnable end-to-end on any laptop in under 0.5 s with **zero AWS credentials and zero third-party runtime dependencies**.

## Architecture

```mermaid
flowchart LR
    GEN["Synthetic Telemetry<br/>(generator.py / JSONL)"] --> BRZ["SQLite Bronze Layer<br/>(raw JSON, INSERT OR IGNORE)"]
    BRZ --> SLV["SQLite Silver Layer<br/>(typed events + 3 indexes)"]
    SLV --> GLD["SQLite Gold Layer<br/>(5-min metric windows + P95)"]
    GLD --> DET["Dual Statistical Detector<br/>(Rolling Z-score + EWMA<br/>anti-poisoning + min_std)"]
    DET --> RCA["Deterministic Domain RCA<br/>(INC-001..INC-003 + Runbooks)"]
    SLV -. "Error evidence query" .-> RCA
    RCA --> REP["Self-Contained Reports<br/>(report.json, report.md,<br/>inline SVG dashboard.html)"]

    subgraph AWS["Production AWS Target (infra/terraform/)"]
        S3["S3 Medallion Lake<br/>(CMK SSE-KMS + TLS-only<br/>+ lifecycle tiering)"]
        CW["CloudWatch Logs & Alarm<br/>+ Encrypted SNS"]
        IAM["Least-Privilege IAM<br/>(kms:ViaService S3+SNS)"]
        BUD["AWS Budgets +<br/>Cost Anomaly Detection"]
    end

    GLD -. "ADR-0001 migration path" .-> S3
```

## Key Features

- **Deterministic Telemetry Generator** (`src/incident_radar/generator.py`): Reproducible 6-hour (`72` × 5-minute windows) AWS telemetry stream covering API Gateway, Lambda, S3, and KMS—with clean baseline mode (`--no-faults`) and 3 classic AWS fault scenarios:
  1. `iam_kms_s3_access_denied` (`w18–w23`): Missing KMS `GenerateDataKey` key-user grant + S3 `PutObject` `403` `AccessDenied`.
  2. `lambda_timeout_throttle` (`w36–w41`): 30-second `Task.TimedOut` (`504`) calls exhausting reserved concurrency (`10`) and triggering `TooManyRequestsException` (`429`).
  3. `api_burst_cost_anomaly` (`w54–w59`): Single-client retry storm (`198.51.100.77`) causing HTTP `503` saturation and an ~80× per-window estimated cost spike.
- **Idempotent SQLite Medallion Pipeline** (`src/incident_radar/pipeline.py`): `bronze_events` → `silver_events` (indexed on `window_index`, `error_code`, and `source_service, is_error`) → `gold_metric_windows` (error rate, AccessDenied/throttle/timeout/503 counts, average & nearest-rank P95 latency, estimated USD cost). Re-running the same events inserts `0` duplicate Bronze rows.
- **Dual Statistical Anomaly Detector** (`src/incident_radar/detector.py`):
  - One-sided **Trailing Rolling Z-score** (`z > 3.5`, trailing 12 clean windows) for acute spikes.
  - One-sided **EWMA Control Chart** (`λ = 0.25`, `L = 3.0`, $\text{UCL} = \mu_0 + L\sigma_0\sqrt{\lambda / (2 - \lambda)}$) for sustained shifts.
  - **Anti-baseline-poisoning**: Alerted windows do not update the rolling history or EWMA state, preventing mid-outage drift and post-recovery tail false positives.
  - **Sparse-count guardrails**: Per-metric `min_std` floor and `min_abs_threshold` ignore isolated benign 1-event blips.
- **Deterministic Domain RCA** (`src/incident_radar/rca.py`): Groups co-occurring alerts into chronologically numbered episodes (`INC-001`–`INC-003`), attaches cross-cutting signals (`error_rate`, `p95_latency_ms`, `estimated_cost_usd`) to the active root domain, computes **full-incident caller/resource attribution** via SQL `GROUP BY` across all matching `silver_events` (reporting exact caller share and switching API 503 titles to *Distributed* when top caller `< 50%`), pulls representative error evidence without reading ground-truth labels, embeds least-privilege IAM/KMS remediation snippets (`kms:ViaService` for S3 & SNS), and links to [`docs/runbooks/`](docs/runbooks/).
- **Zero-CDN Reports** (`src/incident_radar/reporter.py`): Generates `report.json`, `report.md`, and a fully self-contained `dashboard.html` with 4 inline SVG time-series charts and shaded incident bands (zero external URLs, scripts, or fonts).

## Measured Local Benchmark Results

All metrics below were captured directly from local runs on Windows (`Python 3.14.4`, `SQLite 3.50.4`, `seed=42`, `72` × 5-minute windows, `12` warmup windows, `60` evaluated windows):

| Run Mode | Events | DB Size | Runtime | TP / FP / FN / TN | Precision | Recall | F1 | FPR | Incidents |
| --- | ---: | ---: | ---: | :---: | ---: | ---: | ---: | ---: | :---: |
| `fault_injected` | 6,678 | 7,397,376 B | 422.4 ms | 18 / 0 / 0 / 42 | 1.0000 | 1.0000 | 1.0000 | 0.0000 | 3 (`INC-001`–`INC-003`) |
| `baseline` (`--no-faults`) | 5,084 | 5,414,912 B | 323.1 ms | 0 / 0 / 0 / 60 | N/A | N/A | N/A | 0.0000 | 0 (`none`) |

### Detected Incidents (`seed=42`)

| ID | Severity | Scenario | Windows | Duration | Triggered Metrics & Measured Peaks |
| --- | --- | --- | :---: | :---: | --- |
| `INC-001` | `HIGH` | `iam_kms_s3_access_denied` | `w18–w23` | 30 min | `access_denied_count`: `31`, `error_rate`: `0.318681` |
| `INC-002` | `CRITICAL` | `lambda_timeout_throttle` | `w36–w41` | 30 min | `timeout_count`: `16`, `throttle_count`: `20`, `p95_latency_ms`: `30104.28`, `error_rate`: `0.340426`, `estimated_cost_usd`: `$0.008721` |
| `INC-003` | `HIGH` | `api_burst_cost_anomaly` | `w54–w59` | 30 min | `http_503_count`: `143`, `p95_latency_ms`: `2228.62`, `error_rate`: `0.468852`, `estimated_cost_usd`: `$0.059245` |

> **Multi-seed sanity check** (seeds `1, 7, 123, 2026` plus `42`): all 5 fault-injected runs achieved `F1 = 1.0000` (`TP=18, FP=0, FN=0`), and all 5 pure-baseline runs achieved `FP = 0` (`FPR = 0.0000`). **Note**: Synthetic fault benchmarks verify implementation and statistical logic—real production telemetry exhibits seasonality and overlapping faults (see [Limitations](#honest-limitations)).

## Zero-Cost Quickstart

```bash
# Run directly with Python stdlib only (no pip install required)
PYTHONPATH=src python -m incident_radar run --output-dir artifacts/demo_incidents --seed 42
PYTHONPATH=src python -m incident_radar run --no-faults --output-dir artifacts/demo_baseline --seed 42

# Windows PowerShell
$env:PYTHONPATH = "src"
python -m incident_radar run --output-dir artifacts/demo_incidents --seed 42

# Generate raw JSONL first, then run from file
python -m incident_radar generate --output artifacts/telemetry.jsonl --seed 42
python -m incident_radar run --input artifacts/telemetry.jsonl --output-dir artifacts/from_file

# Optional editable install for the `incident-radar` console script
pip install -e ".[dev]"
incident-radar run --output-dir artifacts/demo_incidents --seed 42
```

Run the test suite (compatible with both `unittest` and `pytest`):

```bash
# Stdlib unittest (zero installs)
PYTHONPATH=src python -m unittest discover -s tests -v

# CI-style pytest + coverage
pytest --cov=incident_radar --cov-report=term-missing --cov-fail-under=85
```

## Hardened Docker Usage

Multi-stage `python:3.12-slim` image running as non-root UID `1001:1001` with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, a size-capped `tmpfs` mount, and a Docker named volume (`radar_output`) so Linux runs avoid host bind-mount permission errors:

```bash
docker compose up --build
```

> If you prefer a Linux host bind mount instead of the named volume, create the directory and `chown 1001:1001` first so UID `1001` can write the SQLite DB and reports.

## Production AWS IaC & Security Controls (`infra/terraform/`)

Requires **Terraform `>= 1.10.0`** and `hashicorp/aws ~> 5.80`.

- `modules/observability`: Rotating customer-managed KMS key (CMK) delegating data-plane `kms:Decrypt`/`kms:GenerateDataKey` to account IAM via `kms:ViaService` (`s3` + `sns`), encrypting S3 (with `bucket_key_enabled = true`), CloudWatch Logs (30-day retention + `*AccessDenied*` metric filter & alarm), and SNS; S3 public access block, versioning, `BucketOwnerEnforced`, `prevent_destroy` guards, TLS-only (`s3:*`) + `StringNotEqualsIfExists` SSE-KMS/CMK enforcement + `DenyKmsWithoutExplicitKey` (`Null` key-ID guard blocking fallback to AWS-managed `aws/s3`), and lifecycle tiering (`STANDARD_IA` at 30d → `GLACIER_IR` at 90d → expiration at 365d).
- `modules/iam_least_priv`: Least-privilege `ingest_role` and MFA-gated `analyst_readonly_role` whose IAM identity policies contain zero wildcard actions (`*`) and scope resources to exact S3 prefixes (`bronze/*`, `silver/*`, `gold/*`), log group ARN, SNS ARN, and KMS CMK ARN with `kms:ViaService` (`s3` + `sns`).
- `modules/budget_guard`: Monthly AWS Budgets alert (80% actual / 100% forecasted) plus optional AWS Cost Anomaly Detection monitor (default `false` since AWS permits only one AWS-services monitor per account).
- `environments/dev`: Composes all modules with `allowed_account_ids = [var.account_id]`, a commented S3 remote backend for Terraform 1.10+ native lockfile locking (`use_lockfile = true`, no DynamoDB table required), and [`terraform.tfvars.example`](infra/terraform/environments/dev/terraform.tfvars.example).

```bash
cd infra/terraform/environments/dev
cp terraform.tfvars.example terraform.tfvars
terraform init -backend=false
terraform fmt -check -recursive ../..
terraform validate
```

## CI/CD Workflows (`.github/workflows/`)

Every workflow declares top-level `permissions: {}`, least-privilege per-job permissions (`timeout-minutes: 15`), `persist-credentials: false`, `concurrency` cancellation, and **40-character commit-SHA-pinned Actions** (no mutable branch/version tags):

- [`ci.yml`](.github/workflows/ci.yml): Python `3.11` / `3.12` / `3.13` matrix running `ruff check`, `ruff format --check`, `pytest --cov --cov-fail-under=85`, and both CLI smoke tests.
- [`terraform.yml`](.github/workflows/terraform.yml): `terraform fmt -check`, `terraform validate` across all 3 modules + `dev`, and Trivy IaC config scan (`HIGH,CRITICAL`, `exit-code: "1"` with documented dev exception in [`.trivyignore`](infra/terraform/.trivyignore)).
- [`docker.yml`](.github/workflows/docker.yml): `docker compose config --quiet`, Buildx build, hardened named-volume container smoke test (`--read-only --cap-drop=ALL`), and Trivy image scan.
- [`dependabot.yml`](.github/dependabot.yml): Weekly updates for `github-actions`, `pip`, `docker`, and `terraform`.

> Live CI status for the Python `3.11` / `3.12` / `3.13` matrix (`ruff`, `pytest --cov --cov-fail-under=85`, dual CLI smoke tests), Terraform (`fmt -check`, `validate`, Trivy IaC scan), and Docker (`compose config`, Buildx, hardened named-volume smoke test, Trivy image scan) is tracked by the status badges at the top of this README.

## Documentation

- **Architecture Decision Records**: [`docs/adr/0001`](docs/adr/0001-sqlite-local-medallion-and-aws-migration.md) (SQLite → S3/Athena migration) · [`docs/adr/0002`](docs/adr/0002-statistical-anomaly-detection-and-deterministic-rca.md) (Rolling Z-score + EWMA & deterministic RCA)
- **Operational Runbooks**: [`iam-kms-s3-access-denied.md`](docs/runbooks/iam-kms-s3-access-denied.md) · [`lambda-timeout-throttle.md`](docs/runbooks/lambda-timeout-throttle.md) · [`api-burst-cost-anomaly.md`](docs/runbooks/api-burst-cost-anomaly.md)

## Honest Limitations

- **Synthetic telemetry only (no live `terraform apply`)**: No live AWS account was used. Automated checks for Python `3.11`/`3.12`/`3.13`, Terraform `fmt`/`validate`/Trivy IaC scans, and hardened Docker build/smoke/Trivy image scans run continuously in GitHub Actions (see badges above), while live `terraform apply` against an AWS account has not been executed.
- **Stationary trailing baseline**: The 12-window (1-hour) trailing baseline does not yet model diurnal or weekly seasonality (e.g., business-hour traffic ramps).
- **Single-node SQLite footprint**: Payload text is stored in both `bronze_events` and `silver_events` (~7.40 MB for 6,678 events), making it ideal for local validation and demos rather than multi-TB production streams.
- **Deterministic RCA scope**: Only the 3 modeled fault domains (`iam_kms_s3`, `lambda_compute`, `api_cost`) have tailored remediation templates and runbooks.

## License

MIT — see [`LICENSE`](LICENSE).
