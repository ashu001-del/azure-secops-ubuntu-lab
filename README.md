# Microsoft Entra ID, Sentinel & Logic Apps SOAR Detection Lab

End-to-end Cloud Security Operations (SecOps) and Identity & Access Management (IAM) lab built on native Microsoft security tooling streaming **Microsoft Entra ID** telemetry into **Microsoft Sentinel** and **Microsoft Defender XDR**, running **10 MITRE ATT&CK-mapped KQL detection rules (`SC1–SC10`)**, and automating incident triage through a single **Azure Logic Apps** SOAR playbook (`pb-soc-universal02`).

---

## Architecture Overview

```text
Microsoft Entra ID (SigninLogs & AuditLogs)
        │  Diagnostic Settings (diag-entra-to-soc)
        ▼
Azure Log Analytics Workspace (law-soc-lab | rg-soc-lab)
        │
        ▼
Microsoft Sentinel + Microsoft Defender XDR Unified Portal
        │  10 Scheduled KQL Analytics Rules (SC1–SC10)
        │  Entity Mapping (Account, IP, CloudApplication) + Custom Details
        ▼
Global Automation Rule (SOC-Universal-Auto-Triage: Name contains "SC")
        │  System-Assigned Managed Identity (Microsoft Sentinel Responder)
        ▼
Azure Logic Apps Linear Playbook (pb-soc-universal02)
        └── Posts dynamic Incident Title & Severity triage comment to Defender Case
```

### Core Design Choices
* **Single-Workspace Architecture:** All telemetry, scheduled query rules, hunting queries, and playbooks operate inside a single Resource Group (`rg-soc-lab`) and Log Analytics Workspace (`law-soc-lab`) to eliminate cross-workspace latency and simplify RBAC.
* **Zero-Redundancy SOAR Playbook:** Instead of maintaining 10 separate Logic Apps or fragile parallel branches, one linear playbook (`pb-soc-universal02`) is triggered by a single global Automation Rule (`SOC-Universal-Auto-Triage`) whenever an analytics rule title contains `SC`.
* **Least-Privilege Passwordless Authentication:** Playbook-to-Sentinel actions authenticate via a **System-Assigned Managed Identity** granted the **Microsoft Sentinel Responder** role on `rg-soc-lab` (no stored secrets or personal user tokens).

---

## Detection Scenarios (`SC1–SC10`)

| ID | Analytics Rule Name | Log Table | MITRE ATT&CK Tactics | Key Detection Logic & Entities |
| :--- | :--- | :--- | :--- | :--- |
| **SC1** | Impossible Travel / Multi-Location Sign-In | `SigninLogs` | Initial Access (`TA0001`) | Detects sign-ins for the same `UserPrincipalName` across distinct locations/IPs in a short window. Maps `Account` & `IP`. |
| **SC2** | MFA Fatigue / Repeated Prompts | `SigninLogs` | Credential Access (`TA0006`) | Aggregates repeated MFA denials/timeouts (`ResultType` 500121 / 50074) per user & source IP. Maps `Account` & `IP`. |
| **SC3** | Privilege Escalation / Role Changes | `AuditLogs` | Privilege Escalation (`TA0004`), Persistence (`TA0003`) | Detects `Add member to role` operations for high-privilege Entra ID directory roles. Maps target & actor `Account`. |
| **SC4** | Multi-Location & Failed Sign-In Spike | `SigninLogs` | Credential Access (`TA0006`), Initial Access (`TA0001`) | Correlates distributed failed authentication attempts across multiple IPs for a single identity. |
| **SC5** | Suspicious Inbox Forwarding / Rule Creation | `OfficeActivity` | Collection (`TA0009`), Exfiltration (`TA0010`) | Flags `New-InboxRule` / `Set-InboxRule` operations configured to forward or redirect mail externally. |
| **SC6** | Conditional Access Policy Modified or Deleted | `AuditLogs` | Defense Evasion (`TA0005`) | Alerts on `Update conditional access policy` or `Delete conditional access policy` events. Maps actor `Account`. |
| **SC7** | External Guest User Invited or Added | `AuditLogs` | Persistence (`TA0003`), Initial Access (`TA0001`) | Detects `Invite external user` events in Entra ID B2B collaboration. Maps inviter & guest `Account`. |
| **SC8** | Illicit App Consent or High-Privilege API Permission Granted | `AuditLogs` | Persistence (`TA0003`), Credential Access (`TA0006`) | Monitors `Add app role assignment to service principal` and `Add delegated permission grant` for risky Graph API scopes. Maps `Account` & `CloudApplication`. |
| **SC9** | Emergency Break-Glass Account Activity Detected | `SigninLogs`, `AuditLogs` | Privilege Escalation (`TA0004`), Defense Evasion (`TA0005`) | High-severity alert on any sign-in or modification involving designated emergency break-glass accounts. |
| **SC10** | Bulk User Deletion or Mass Account Suspension | `AuditLogs` | Impact (`TA0040`), Defense Evasion (`TA0005`) | Uses `summarize ... by ActorUPN, bin(TimeGenerated, 15m)` to trigger when `>= 3` `Delete user` or `Disable account` events occur within 15 minutes. |

---

## Sample KQL Detection Queries

### SC6 — Conditional Access Policy Modified or Deleted
```kusto
AuditLogs
| where TimeGenerated > ago(30m)
| where Category == "Policy"
| where OperationName has_any ("Update conditional access policy", "Delete conditional access policy")
| extend ActorUPN = tostring(InitiatedBy.user.userPrincipalName)
| extend PolicyName = tostring(TargetResources[0].displayName)
| project TimeGenerated, OperationName, ActorUPN, PolicyName, Result
```

### SC8 — Illicit App Consent / High-Privilege API Permission Grant
```kusto
AuditLogs
| where TimeGenerated > ago(30m)
| where OperationName has_any (
    "Add app role assignment to service principal",
    "Add delegated permission grant",
    "Consent to application"
)
| extend ActorUPN = tostring(InitiatedBy.user.userPrincipalName)
| extend AppDisplayName = tostring(TargetResources[0].displayName)
| project TimeGenerated, OperationName, ActorUPN, AppDisplayName, TargetResources
```

### SC10 — Bulk User Deletion or Mass Account Suspension
```kusto
AuditLogs
| where TimeGenerated > ago(30m)
| where Category == "UserManagement"
| where OperationName has_any ("Delete user", "Disable account")
| extend ActorUPN = tostring(InitiatedBy.user.userPrincipalName)
| extend TargetUser = tostring(TargetResources[0].userPrincipalName)
| where ActorUPN !contains "breakglass"
| summarize
    ActionCount = count(),
    Operations = make_set(OperationName),
    AffectedUsers = make_set(TargetUser),
    FirstAction = min(TimeGenerated),
    LastAction = max(TimeGenerated)
    by ActorUPN, bin(TimeGenerated, 15m)
| where ActionCount >= 3
| project FirstAction, LastAction, ActorUPN, ActionCount, Operations, AffectedUsers
```

---

## Engineering Challenges & Troubleshooting Log

| Problem Encountered | Root Cause | Resolution |
| :--- | :--- | :--- |
| **Logic App `BadRequest` on `Add comment to incident (V3)`** | Manual resubmissions or missing dynamic picker tokens passed an empty/malformed `Incident ARM id` or unparsed JSON fields. | Inspected raw trigger output JSON and explicitly bound `Incident ARM id` to `@triggerBody()?['object']?['id']` and comment tokens to `@triggerBody()?['object']?['properties']?['title']` and `?['severity']`. |
| **Duplicate Playbook Comments & Branch Failures** | Parallel branches in early playbook drafts caused partial failures and duplicate comment execution. | Refactored into a single straight-line workflow (`pb-soc-universal02`) controlled by one global Automation Rule condition (`Analytics rule name Contains SC`). |
| **False Positives on Administrative User Offboarding** | Single-event triggers on `Delete user` fired during routine single-user administrative actions. | Applied time-bucketed KQL aggregation (`bin(TimeGenerated, 15m)`) with `ActionCount >= 3` and excluded break-glass accounts (covered separately by SC9). |
| **Missed Events Between Polling Cycles** | Tight lookback windows risked missing delayed Entra ID diagnostic log ingestion. | Standardized scheduled rules to run every **5 minutes** with a **30-minute** lookback window and verified table ingestion via KQL before testing. |

---
## Validation Evidence

### Unified Defender XDR Incidents (`SC1–SC10`)
- **Lab Baseline — Initial Sentinel-to-Defender Ingestion Validation (`ID 2: sostext`):**
  ![Lab Validation Test Incident](docs/images/00-lab-validation-test-incident.png)
- **SC1 — Impossible Travel / Multi-Location Sign-In & Playbook Triage (`ID 5: pb-sc1-triage`):**
  ![SC1 Incident Overview](docs/images/01-sc1-incident-overview.png)
- **SC2 — MFA Fatigue Attack Graph & IP Correlation:**
  ![SC2 Incident](docs/images/02-sc2-mfa-fatigue-incident.png)
- **SC3 — Privileged Role Escalation:**
  ![SC3 Incident](docs/images/03-sc3-privilege-escalation-incident.png)
- **SC4 — Multi-Location & Failed Sign-In Spike (`ID 33`):**
  ![SC4 Incident](docs/images/04-sc4-multi-location-signin-incident.png)
- **SC6 — Conditional Access Policy Tampering & Automated SOAR Comment:**
  ![SC6 Incident](docs/images/06-sc6-conditional-access-modified-incident.png)
  ![SC6 Playbook Comment](docs/images/06-sc6-playbook-triage-comment.png)
- **SC7 — External Guest User Invitation:**
  ![SC7 Incident](docs/images/07-sc7-external-guest-invited-incident.png)
- **SC8 — Illicit OAuth App Consent (Microsoft Graph & Test App Correlation):**
  ![SC8 Incident](docs/images/08-sc8-illicit-app-consent-incident.png)
- **SC9 — Emergency Break-Glass Account Activity:**
  ![SC9 Incident](docs/images/09-sc9-breakglass-activity-incident.png)
- **SC10 — Bulk User Deletion / Mass Account Suspension:**
  ![SC10 Incident](docs/images/10-sc10-bulk-user-deletion-incident.png)

### SOAR Playbook Schema Fix & Execution Proof
- **Playbook Dynamic Content Picker Configuration (`pb-soc-universal02`):**
  ![Playbook Dynamic Content Picker](docs/images/soar-01-playbook-dynamic-content-picker.png)
- **Dynamic Content & `triggerBody()` Schema Expression Fix:**
  ![Playbook Expression Fix](docs/images/soar-02-playbook-expression-schema-fix.png)
- **Logic App Run History (`Succeeded` Execution):**
  ![Playbook Run History](docs/images/soar-03-logic-app-run-history-succeeded.png)



# Azure SecOps Ubuntu Lab

Hands-on Terraform + GitHub Actions OIDC lab deploying an Ubuntu 24.04 Nginx host, VNet/NSG rules, and Log Analytics workspace inside `rg-interview-lab-01`.

## What Is Included
- `site/index.html`: Static demo site.
- `infra/`: Terraform configuration for VNet, NSG, public IP, Ubuntu VM, and Log Analytics.
- `scripts/check_nsg_and_logs.sh`: Quick Azure CLI inspection script.
- `.github/workflows/deploy.yml`: Passwordless OIDC deployment workflow.

## Security & Cost Guardrails
- No secrets, keys, or subscription IDs are committed to this repository.
- Delete `rg-interview-lab-01` after testing to stop Azure free-credit consumption.
- ## Security Architecture & Lab Evidence

### 1. Passwordless CI/CD & Infrastructure as Code (Terraform + OIDC)
- Deployed Azure infrastructure (`rg-interview-lab-01`) via GitHub Actions using **Microsoft Entra ID OIDC** federation (zero stored client secrets).
- Replaced inbound CI/CD SSH exposure with **Azure VM Run Command** over the control plane while restricting port 22 on `nsg-web-lab` to a single admin `/32` CIDR.

![CI/CD OIDC Deployment](docs/images/01-cicd-oidc-deploy.png)
![NSG Least Privilege Rules](docs/images/02-nsg-least-privilege.png)

### 2. SIEM, Telemetry & CSPM Posture (Sentinel, Monitor & Defender)
- Connected Log Analytics workspace (`law-lab-sentinel-01`) to **Microsoft Sentinel** with analytics rules enabled.
- Verified host-level disk/IOPS telemetry in **Azure Monitor** on `vm-ubuntu-lab01` prior to lab teardown.
- Audited subscription recommendations with **Microsoft Defender for Cloud (Foundational CSPM)**; compute and SIEM resources were deleted afterward to preserve Free Trial credits.

![Microsoft Sentinel Analytics](docs/images/07-sentinel-analytics-rules.png)
![Azure Monitor VM Telemetry](docs/images/08-vm-azure-monitor-metrics.png)
![Defender for Cloud Posture](docs/images/06-defender-cspm-posture.png)

### 3. AI Security & IAM Governance (Microsoft Foundry)
- Assigned **Entra ID RBAC** roles (`Foundry User` least-privilege access alongside inherited project roles) for project governance.
- Configured **Foundry Guardrails** to block user-input jailbreak attempts and checked monitor/cost telemetry.

![Foundry Entra ID RBAC](docs/images/05-foundry-entra-rbac.png)
![Foundry Jailbreak Guardrails](docs/images/04-foundry-jailbreak-guardrail.png)
![Foundry Observability and Cost Control](docs/images/03-foundry-monitor-cost.png)
