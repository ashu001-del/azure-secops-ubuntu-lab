# Sentinel KQL Triage & Posture Notes

> Lab note: Compute and SIEM resources (`rg-interview-lab-01`, `law-lab-sentinel-01`) were deleted after verification to keep Free Trial credit burn at $0.

## 1. Failed or Unusual Entra ID Sign-Ins
```kql
SigninLogs
| where TimeGenerated > ago(24h)
| where ResultType != 0
| summarize FailedAttempts = count() by UserPrincipalName, IPAddress, ResultType, ConditionalAccessStatus
| order by FailedAttempts desc
# Sentinel KQL Triage & Posture Notes

> Lab note: Compute and SIEM resources (`rg-interview-lab-01`, `law-lab-sentinel-01`) were deleted after verification to keep Free Trial credit burn at $0.

## 1. Failed or Unusual Entra ID Sign-Ins
```kql
SigninLogs
| where TimeGenerated > ago(24h)
| where ResultType != 0
| summarize FailedAttempts = count() by UserPrincipalName, IPAddress, ResultType, ConditionalAccessStatus
| order by FailedAttempts desc
```

## 2. Azure Control-Plane Changes (RBAC, NSG, Policy)
```kql
AzureActivity
| where TimeGenerated > ago(7d)
| where OperationNameValue has_any (
    "MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE",
    "MICROSOFT.NETWORK/NETWORKSECURITYGROUPS/SECURITYRULES/WRITE",
    "MICROSOFT.RESOURCES/DEPLOYMENTS/WRITE"
  )
| project TimeGenerated, Caller, OperationNameValue, ActivityStatusValue, ResourceGroup
| order by TimeGenerated desc
```

## 3. Evidence Mapping
- `07-sentinel-analytics-rules.png` — Analytics blade for `law-lab-sentinel-01` with enabled rule visibility.
- `08-vm-azure-monitor-metrics.png` — Pre-teardown host disk/IOPS telemetry on `vm-ubuntu-lab01`.
- `06-defender-cspm-posture.png` — Foundational CSPM posture view (note active status filters and post-teardown state).
