# Interview & Resume Guide — `aws-incident-radar`

Tailored for **Statistics + Informatics (Cloud Computing)** targeting North America **Cloud, Data, DevOps, and Cloud Support Co-op** roles. Every metric below comes verbatim from verified local runs (`Python 3.14.4`, `SQLite 3.50.4`, `seed=42`).

---

## 1. ATS-Ready Resume Bullets

*(Pick 3–4 matching the target role; never alter measured figures.)*

**Cloud / DevOps / SRE focus**
- Engineered a zero-cost Python/SQLite AWS telemetry observability pipeline (`6,678` events across `72` 5-minute Medallion windows in `301.9 ms`) pairing Rolling Z-score and EWMA control charts with anti-baseline-poisoning guards, achieving `1.0000` F1 (`TP=18, FP=0, FN=0`) on 3 injected outage modes and `0.0000` FPR across `60` pure-baseline windows (verified across 5 random seeds).
- Authored modular Terraform (`>= 1.10`, S3 native `use_lockfile = true` backend) provisioning CMK-encrypted S3/CloudWatch/SNS, TLS-only bucket policies, lifecycle cost tiering (`STANDARD_IA` → `GLACIER_IR`), AWS Budgets/Cost Anomaly alerts, and least-privilege IAM roles scoped with `kms:ViaService` (zero `*` wildcards).
- Built hardened multi-stage non-root Docker packaging (`read_only: true`, `cap_drop: ALL`, `no-new-privileges`) and least-privilege GitHub Actions CI/CD (`permissions: {}`, Python `3.12`/`3.13` matrix, `ruff`, `pytest --cov` at `85.23%` coverage, `terraform validate`, and Trivy IaC/container scans — all verified green).

**Data / Analytics focus**
- Designed an idempotent SQLite Medallion lakehouse (`bronze_events` → indexed `silver_events` → `gold_metric_windows` with nearest-rank P95 latency and estimated USD cost) processing `5,084–6,678` events in `228.6–301.9 ms` with `0` duplicate rows on replay, plus a documented S3/Parquet/Athena migration ADR.
- Implemented dual Statistical Process Control anomaly detection combining one-sided Trailing Rolling Z-score (`z > 3.5`) and EWMA (`λ = 0.25, L = 3.0`) with sparse-count `min_std` floors, cutting benign noise false positives to `0` while attributing correlated `estimated_cost_usd` spikes (`$0.008721` Lambda timeouts, `$0.059245` API retry storm) to root domains.

**Cloud Support focus**
- Automated deterministic Root Cause Analysis correlating Silver-layer error evidence to numbered incident reports (`INC-001`–`INC-003`), runbooks, and least-privilege IAM/KMS remediation policies covering `KMS.AccessDeniedException` / `S3 PutObject 403`, Lambda `Task.TimedOut` concurrency exhaustion, and single-client API Gateway retry storms.

---

## 2. 2-Minute Recruiter / Hiring Manager Pitch

> "I built **aws-incident-radar** to combine my Statistics background with AWS cloud operations and data engineering—under the real constraint of having zero AWS credits to burn.
>
> It's a pure-Python standard-library toolkit that models a 6-hour AWS telemetry stream (`72` 5-minute windows across API Gateway, Lambda, S3, and KMS), ingests it through an **idempotent SQLite Medallion pipeline** (Bronze raw JSON → indexed Silver events → Gold 5-minute aggregates with P95 latency and estimated cost), and runs a **dual statistical anomaly detector**: a one-sided Rolling Z-score for sudden spikes paired with an EWMA control chart for sustained shifts.
>
> Two statistical details I'm proud of: first, I skip alerted windows when updating the rolling baseline and EWMA state to prevent **baseline poisoning** and post-recovery tail false positives; second, I add `min_std` and minimum absolute floors so sparse 1-event noise doesn't page on-call. Across 5 random seeds on the synthetic benchmark, it hit **1.0 F1** on 3 classic AWS incidents—KMS/S3 `AccessDenied`, Lambda 30s timeouts causing reserved concurrency throttles, and a single-client API retry storm driving an 80× cost spike—and **0.0000 FPR** on pure baseline traffic, finishing in ~302 ms.
>
> Around the core, I shipped the real production blueprint: modular **Terraform >= 1.10** with CMK encryption, `kms:ViaService`-scoped IAM, lifecycle tiering, and AWS Budgets; a hardened non-root **Docker** setup; **GitHub Actions** with `permissions: {}` and Trivy scans; plus **ADRs and runbooks**. And I'm upfront about what's synthetic versus validated in live AWS."

---

## 3. 10-Minute Deep-Dive Walkthrough

1. **Problem & Constraints (1 min)**: Demonstrate end-to-end Cloud Support/SRE + Data Engineering rigor at `$0` cost and zero compiled dependency risk on Python `3.14.4`.
2. **Data Layer — Medallion & Idempotency (2 min)**: Walk `bronze_events` (`INSERT OR IGNORE` keyed by deterministic SHA-256 `event_id`) → `silver_events` (3 B-tree indexes for fast RCA evidence queries) → `gold_metric_windows` (nearest-rank P95 + cost). Explain ADR-0001 mapping to S3 + Parquet + Glue + Athena.
3. **Statistical Engine — Why Two Detectors? (2 min)**:
   - Z-score (`z > 3.5`) catches acute jumps fast.
   - EWMA (`λ=0.25, L=3.0`, $\text{UCL} = \mu_0 + L\sigma_0\sqrt{\lambda/(2-\lambda)}$) accumulates sustained shifts.
   - Walk through the **real bug I caught while testing**: `estimated_cost_usd` fired during *both* Lambda timeouts (`$0.008721`) and the API retry storm (`$0.059245`). Instead of raising the threshold to hide a real Lambda billing signal, I reclassified `estimated_cost_usd` as `cross_cutting` so it attaches accurately to `INC-002` (Lambda compute cost impact) and `INC-003` (API retry storm) — collapsing 4 noisy episodes into the exact 3 true incidents.
4. **Deterministic RCA & Security (2 min)**: Explain why I chose deterministic domain correlation + Silver evidence queries over an LLM (zero hallucinated `*` IAM policies, reproducible, offline). Walk the 5-step IAM/KMS/S3 evaluation order.
5. **Production IaC, Docker & CI/CD (2 min)**: Walk the 3 Terraform modules (`observability`, `iam_least_priv`, `budget_guard`), `use_lockfile = true` (Terraform 1.10+ replacing DynamoDB locking), `read_only: true` + `cap_drop: ALL` Docker runtime, and `permissions: {}` GitHub Actions workflows.
6. **Honest Limitations & Next Steps (1 min)**: State limitations clearly before being asked (see Section 5).

---

## 4. Likely Technical Follow-Up Questions

- **Q: Why does your synthetic benchmark hit `1.0000` F1? Isn't that suspicious?**
  - *A*: Yes—in real production you should distrust `1.0` F1. Here, the 3 fault modes are cleanly separated, injected after warmup, and well above baseline noise, so `1.0` verifies the statistical math, anti-poisoning logic, and domain grouping—not real-world accuracy. Next step on real traffic: add seasonal-trend decomposition (STL) or hour-of-week baselines and evaluate on messy overlapping faults.
- **Q: Walk me through why S3 `PutObject` returns `403 AccessDenied` when the IAM role already has `s3:PutObject`.**
  - *A*: Follow AWS evaluation order: explicit `Deny` (SCP, permission boundary, bucket policy `aws:SecureTransport` or encryption header condition) → IAM identity policy → S3 bucket policy → **KMS key policy** (for SSE-KMS with a CMK, both IAM AND the key policy must allow `kms:GenerateDataKey`, often missed when adding Key Admins but not Key Users) → VPC Endpoint policy.
- **Q: Why did `lambda_timeout_throttle` trigger both `504` and `429`?**
  - *A*: Long 30s timeouts hold all `10` reserved concurrency slots open, so new invocations are immediately throttled with `429 TooManyRequestsException`. Fix the root cause (downstream client timeout + SQS/DLQ buffering + right-sizing) before raising concurrency, or you risk amplifying the outage downstream.
- **Q: Why `use_lockfile = true` in Terraform `1.10+`?**
  - *A*: Native S3 state locking eliminates the extra DynamoDB table resource, reducing IaC surface area and cost while keeping state locking atomic via S3 conditional writes.

---

## 5. Honest Limitations (Say Proactively)

1. **No live AWS `terraform apply` yet**: I do not have an active AWS account or credits in this environment. Python `3.12`/`3.13` (`ruff`, `pytest --cov` at `85.23%`), Terraform `fmt`/`validate`/Trivy IaC scans, and hardened Docker build/smoke/Trivy image scans are verified green in GitHub Actions CI, while live `terraform apply` against an AWS account has not been executed.
2. **Stationary baseline**: Trailing 12-window (1-hour) baselines assume short-term stationarity and do not account for diurnal/weekly traffic cycles.
3. **Storage overhead in SQLite**: Retaining raw JSON in `bronze_events` alongside structured columns and 3 indexes in `silver_events` produces a `7.40 MB` DB for `6,678` events (`~1.1 KB/event`), which is fine locally but motivates Parquet compression on S3 in production.
4. **Fixed scenario templates**: Deterministic RCA only handles the 3 modeled AWS failure domains (`iam_kms_s3`, `lambda_compute`, `api_cost`).
