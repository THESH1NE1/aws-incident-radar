# Runbook: Single-Client API Retry Storm & Cost Anomaly (`api_burst_cost_anomaly`)

- **Incident Domain**: `api_cost`
- **Typical Severity**: `HIGH`
- **Alert Signals**: `http_503_count`, `estimated_cost_usd`, `p95_latency_ms`, `error_rate`
- **Key Error Codes**: `ServiceUnavailableException`

## 1. Symptoms & Blast Radius

- Sudden spike in API Gateway request volume from a single client IP (`198.51.100.77`) and principal (`partner-sync-client`).
- ~60% of burst requests fail with HTTP `503` (`ServiceUnavailableException`) and elevated tail latency (900–2,400 ms).
- Per-window estimated request cost surges by ~80× compared to normal baseline windows (~$0.00065 → ~$0.059 USD per 5 minutes).

## 2. Triage Steps

1. **Attribute the Source**: Group `silver_events` by `source_ip` and `principal_arn` to distinguish a single misbehaving integration from distributed abuse.
2. **Confirm Retry-Loop Signature**: Check whether `503` rate and total request volume climb together—classic retry storms feed back into backend saturation.
3. **Quantify FinOps Impact**: Sum `estimated_cost_usd` for the offending principal and project hourly/daily run-rate if unmitigated.

## 3. Diagnostic Queries

Local Silver-layer query:

```sql
SELECT window_index, source_ip, principal_arn,
       COUNT(*) AS total_reqs,
       SUM(CASE WHEN status_code = 503 THEN 1 ELSE 0 END) AS http_503s,
       ROUND(SUM(estimated_cost_usd), 5) AS est_cost_usd
FROM silver_events
WHERE source_service = 'apigateway'
GROUP BY window_index, source_ip, principal_arn
HAVING total_reqs > 50
ORDER BY window_index DESC, total_reqs DESC;
```

## 4. Immediate Containment & Long-Term Fix

1. **Throttle the Offending Client**: Apply an AWS WAF rate-based rule or API Gateway Usage Plan quota/rate limit scoped to the offending API key or IP range.
2. **Fix Client Retry Policy**: Require the client owner (`partner-sync-client`) to implement **exponential backoff with full jitter** and a strict retry cap (e.g., max 3 attempts), honoring `Retry-After`.
3. **Protect FinOps Ceiling**: Ensure `infra/terraform/modules/budget_guard` is deployed (80% actual / 100% forecasted monthly AWS Budgets + daily Cost Anomaly Detection subscription).
4. **Add Circuit Breakers / Caching**: Cache idempotent read endpoints or shed non-critical traffic early at the edge (`429`) instead of overloading downstream services (`503`).

## 5. Verification

- Verify `http_503_count`, `p95_latency_ms`, and `estimated_cost_usd` return to baseline within one to two 5-minute windows after throttling takes effect.
- Monitor AWS Budgets / Cost Anomaly Detection for 24 hours to confirm no residual spend spike.

## 6. SAA-C03 Takeaway

Fail fast and cheaply at the edge (**API Gateway throttling / WAF rate-based rules**) to protect both availability and cloud spend; client retries without **exponential backoff + jitter** turn brief blips into self-inflicted DDoS and FinOps incidents.
