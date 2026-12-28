# Runbook: Lambda Timeout & Concurrency Exhaustion (`lambda_timeout_throttle`)

- **Incident Domain**: `lambda_compute`
- **Typical Severity**: `CRITICAL`
- **Alert Signals**: `timeout_count`, `throttle_count`, `p95_latency_ms`, `error_rate`, `estimated_cost_usd`
- **Key Error Codes**: `Task.TimedOut`, `TooManyRequestsException`

## 1. Symptoms & Blast Radius

- Lambda function `incident-radar-enricher` returns HTTP `504` (`Task.TimedOut`) at ~30,000 ms duration.
- Concurrent requests pile up and exhaust the reserved concurrency limit (`10`), causing immediate `429` (`TooManyRequestsException`) throttles for new callers.
- Per-window AWS compute cost rises sharply because timed-out invocations are billed for the full 30-second execution duration.

## 2. Triage Steps

1. **Separate Timeouts from Throttles**: Confirm whether `Task.TimedOut` preceded or coincided with `TooManyRequestsException`. Long timeouts almost always *cause* concurrency starvation, not the other way around.
2. **Inspect Duration & Downstream Dependencies**: Check CloudWatch Logs / X-Ray traces for stalled HTTP calls, unindexed database queries, or missing socket read timeouts.
3. **Check Concurrency Configuration**: Verify whether reserved concurrency is set too low for burst traffic or whether another function is consuming the unreserved account pool.
4. **Verify Retry Amplification**: Confirm synchronous callers are not retrying immediately on `504`/`429` without exponential backoff + jitter.

## 3. Diagnostic Queries

Local Silver-layer query:

```sql
SELECT window_index, error_code, COUNT(*) AS cnt,
       ROUND(AVG(latency_ms), 1) AS avg_ms,
       ROUND(SUM(estimated_cost_usd), 5) AS cost_usd
FROM silver_events
WHERE source_service = 'lambda'
  AND error_code IN ('Task.TimedOut', 'TooManyRequestsException')
GROUP BY window_index, error_code
ORDER BY window_index, error_code;
```

## 4. Remediation & Hardening

1. **Set Aggressive Downstream Timeouts**: Enforce connect/read timeouts well below the Lambda timeout (e.g., 3s–5s) so failing calls release concurrency slots quickly.
2. **Right-Size Memory & Timeout**: Benchmark CPU-bound steps (Lambda scales vCPU proportionally with memory) and avoid leaving blanket 30s timeouts on fast API handlers.
3. **Buffer with SQS + DLQ**: Place an SQS queue in front of asynchronous enrichment work with `ReportBatchItemFailures` and a Dead-Letter Queue (DLQ) for poison pills.
4. **Least-Privilege DLQ Permission**: Grant only `sqs:SendMessage` scoped to the exact DLQ ARN.
5. **Caution Before Raising Concurrency**: Do not blindly raise reserved concurrency while a downstream database or API is unhealthy—you risk converting timeouts into a full downstream outage.

## 5. Verification

- Confirm `timeout_count` and `throttle_count` return to `0` across at least two consecutive 5-minute windows.
- Confirm `p95_latency_ms` returns near baseline (~200 ms) and `estimated_cost_usd` drops back to baseline (~$0.0006–$0.0007 per 5-minute window).

## 6. SAA-C03 Takeaway

**Reserved concurrency** serves two roles: it guarantees capacity for a critical function *and* caps maximum concurrency to protect downstream dependencies—meaning a slow dependency inside a low-cap function rapidly cascades into `429` throttles and wasted GB-second billing.
