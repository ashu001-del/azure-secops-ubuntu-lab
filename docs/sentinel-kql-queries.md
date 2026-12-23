# Sentinel KQL Triage & Posture Notes

> Lab note: Compute and SIEM resources (`rg-interview-lab-01`, `law-lab-sentinel-01`) were deleted after verification to keep Free Trial credit burn at $0.

## 1. Failed or Unusual Entra ID Sign-Ins
```kql
SigninLogs
| where TimeGenerated > ago(24h)
| where ResultType != 0
| summarize FailedAttempts = count() by UserPrincipalName, IPAddress, ResultType, ConditionalAccessStatus
| order by FailedAttempts desc
