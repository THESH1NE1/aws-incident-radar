# Architecture Decision Records (ADRs)

This directory tracks key architectural and statistical design decisions for `aws-incident-radar` using the [MADR](https://adr.github.io/madr/) format.

## Index

| ADR | Title | Status | Date |
| --- | --- | --- | --- |
| [0001](0001-sqlite-local-medallion-and-aws-migration.md) | Use SQLite for Local Medallion Pipeline with S3/Athena Migration Path | Accepted | 2026-12-28 |
| [0002](0002-statistical-anomaly-detection-and-deterministic-rca.md) | Pair Trailing Rolling Z-Score + EWMA with Deterministic Domain RCA | Accepted | 2026-12-28 |
