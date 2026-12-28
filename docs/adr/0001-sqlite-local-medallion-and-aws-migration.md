# ADR-0001: Use SQLite for Local Medallion Pipeline with S3/Athena Migration Path

## Status

Accepted (2026-12-28)

## Context

`aws-incident-radar` must run reliably and reproducibly on a developer laptop (Windows, Python 3.14.4, **no AWS account or credits, zero third-party runtime dependencies**) while modeling production-grade AWS observability data engineering patterns (Bronze/Silver/Gold Medallion layering, idempotency, evidence drill-down, and FinOps cost tracking).

Python 3.14 is newly released, so relying on heavy compiled packages (such as `pyarrow`, `duckdb`, or `pandas`) introduces unnecessary wheel/compilation failures for reviewers trying to run the demo locally.

## Decision Drivers

- **$0 reproducible execution**: Any reviewer with Python >= 3.11 must be able to run the full pipeline offline with zero cloud credentials.
- **Zero dependency fragility**: Pure Python standard library (`sqlite3`, `json`, `statistics`, `html`) works cleanly across Python 3.12, 3.13, and 3.14.
- **Strict idempotency**: Re-ingesting overlapping telemetry batches must never duplicate Bronze events or drift Gold window aggregations.
- **Credible AWS production mapping**: Storage layout and SQL semantics must map cleanly onto S3 + Glue/Athena + Terraform (`infra/terraform/`).

## Considered Options

### Option 1: SQLite (stdlib `sqlite3`) — Chosen
- **Pros**: Zero dependencies, ACID transactions, primary-key idempotency (`INSERT OR IGNORE`), B-tree indexing for Silver evidence lookups, ~229–302 ms end-to-end runtime for 5,084–6,678 events on Python 3.14.
- **Cons**: Single-writer local file (~5.41 MB for 5,084 events and ~7.40 MB for 6,678 events because raw Bronze JSON and parsed Silver columns coexist in the same DB); not suited for multi-terabyte distributed ingestion.

### Option 2: DuckDB + Parquet
- **Pros**: Superior columnar compression and analytical scan speed; mirrors S3 Parquet lakehouses closely.
- **Cons**: External binary wheel dependency (risk of build failures on bleeding-edge Python versions like 3.14) and larger container image footprint.

### Option 3: Live AWS S3 + Athena + Glue
- **Pros**: Exact production execution path.
- **Cons**: Requires an active AWS account, incurs ongoing storage/query/KMS costs, and breaks zero-cost offline reproducibility for recruiters and CI.

## Decision

Implement the local Medallion pipeline (`bronze_events` -> `silver_events` -> `gold_metric_windows`) in **Python stdlib `sqlite3`**, paired with modular Terraform (`infra/terraform/`) that provisions the equivalent production AWS primitives (CMK-encrypted S3 with lifecycle tiering, CloudWatch Logs/Metric Filter/Alarm, encrypted SNS, least-privilege IAM, and AWS Budgets).

## Migration Path to AWS Production

| Local SQLite Layer | AWS Production Target | Key Changes |
| --- | --- | --- |
| `bronze_events` (raw JSON) | S3 `bronze/` prefix (SSE-KMS, gzipped JSONL) | Replace `INSERT OR IGNORE` with content-addressed S3 keys (`dt=/hour=/event_id`) or Kinesis Firehose deduplication |
| `silver_events` (typed + indexed) | S3 `silver/` prefix (Parquet, partitioned by `dt`, cataloged in Glue) | AWS Glue / Lambda ETL enforces schema evolution and writes typed Parquet files |
| `gold_metric_windows` (5m aggregates) | Amazon Athena / Redshift Serverless / CloudWatch Metrics | Partition-pruned 5-minute window aggregations backing dashboard & anomaly detection |

## Consequences

### Positive
- Zero setup friction: `python -m incident_radar run` works out of the box in ~300 ms at $0 cost.
- Complete transactional idempotency verified directly by unit tests (`bronze_inserted == 0` on replay).
- Clean separation between local analytics runtime and Terraform IaC deployment target.

### Negative
- Local database duplicates payload text between `bronze_events` and `silver_events` (~1.1 KB/event total including indexes).
- SQLite lacks native `PERCENTILE_CONT`, so `p95_latency_ms` is computed in Python via nearest-rank sorting per 5-minute window.
- Single-node execution does not exercise S3 eventual/concurrent writer semantics or IAM policy evaluation in live AWS.

## Related Decisions

- [ADR-0002](0002-statistical-anomaly-detection-and-deterministic-rca.md) — Statistical anomaly detection and deterministic RCA
