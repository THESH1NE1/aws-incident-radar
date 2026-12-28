# Runbook: IAM / KMS / S3 `AccessDenied` Spike (`iam_kms_s3_access_denied`)

- **Incident Domain**: `iam_kms_s3`
- **Typical Severity**: `HIGH`
- **Alert Signals**: `access_denied_count`, `error_rate`
- **Key Error Codes**: `KMS.AccessDeniedException`, `AccessDenied`

## 1. Symptoms & Blast Radius

- S3 `PutObject` calls writing SSE-KMS encrypted batches to `bronze/` return HTTP `403`.
- AWS KMS `GenerateDataKey` calls from `incident-radar-ingest-role` fail with `KMS.AccessDeniedException`.
- Downstream Silver/Gold pipeline freshness stalls because Bronze ingestion drops events.

## 2. 5-Step Policy-Evaluation Triage

Evaluate AWS authorization strictly in policy-evaluation order:

1. **Explicit Deny & Guardrails First**: Check AWS Organizations SCPs, IAM permission boundaries, and S3 bucket policy `Deny` statements (`aws:SecureTransport`, `s3:x-amz-server-side-encryption`). Any explicit `Deny` overrides all `Allow` statements.
2. **IAM Identity Policy**: Verify the caller role (`incident-radar-ingest-role`) allows `s3:PutObject` / `s3:GetObject` on the exact prefix (`arn:aws:s3:::<bucket>/bronze/*`) and `kms:GenerateDataKey` / `kms:Decrypt` on the target CMK ARN.
3. **S3 Bucket Resource Policy**: Confirm the bucket policy does not reject the principal ARN, prefix, or encryption header. Either omit both SSE headers (to inherit the bucket's default CMK) or pass **both** `ServerSideEncryption: aws:kms` and `SSEKMSKeyId` matching the CMK ARN—specifying `aws:kms` without an explicit key ID is denied by `DenyKmsWithoutExplicitKey` so uploads cannot fall back to AWS-managed `aws/s3`.
4. **KMS Customer-Managed Key Policy**: For SSE-KMS objects, **both** the IAM identity policy **and** the KMS key policy must permit the caller. A common misconfiguration is granting Key Administrator permissions without adding the workload role as a **Key User**.
5. **Network & Encryption Context**: If traffic traverses a VPC S3 Gateway Endpoint, confirm the endpoint policy permits the target bucket and KMS `kms:ViaService` matches `s3.<region>.amazonaws.com`.

## 3. Diagnostic Queries

Local Silver-layer query (zero cost):

```sql
SELECT event_id, timestamp, source_service, event_name,
       principal_arn, resource_arn, error_code, error_message
FROM silver_events
WHERE error_code IN ('KMS.AccessDeniedException', 'AccessDenied')
ORDER BY timestamp DESC
LIMIT 20;
```

Production CloudTrail / CloudWatch Logs Insights query:

```text
fields @timestamp, eventSource, eventName, userIdentity.arn, errorCode, errorMessage
| filter errorCode in ["AccessDenied", "KMS.AccessDeniedException"]
| sort @timestamp desc
| limit 25
```

## 4. Least-Privilege Remediation

Attach scoped permissions (never use `Action: "*"` or `Resource: "*"` on IAM policies):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllowBronzePutObjectScoped",
      "Effect": "Allow",
      "Action": ["s3:PutObject", "s3:GetObject"],
      "Resource": "arn:aws:s3:::incident-radar-telemetry-dev/bronze/*"
    },
    {
      "Sid": "AllowKmsViaS3AndSns",
      "Effect": "Allow",
      "Action": ["kms:GenerateDataKey", "kms:Decrypt"],
      "Resource": "arn:aws:kms:us-east-1:123456789012:key/11112222-3333-4444-5555-666677778888",
      "Condition": {
        "StringEquals": {
          "kms:ViaService": [
            "s3.us-east-1.amazonaws.com",
            "sns.us-east-1.amazonaws.com"
          ]
        }
      }
    }
  ]
}
```

## 5. Verification & Prevention

- Run a single synthetic `PutObject` with SSE-KMS and confirm HTTP `200` in CloudTrail.
- Replay dropped Bronze batches (pipeline `event_id` primary keys ensure idempotency).
- Gate policy changes with Terraform `plan`, IAM Access Analyzer, and Trivy (`infra/terraform/modules/iam_least_priv`).

## 6. SAA-C03 Takeaway

S3 default encryption with a **customer-managed KMS key (CMK)** requires **dual authorization** (IAM policy + KMS key policy) for `kms:GenerateDataKey` on write and `kms:Decrypt` on read—unlike SSE-S3 or AWS-managed `aws/s3` defaults.
