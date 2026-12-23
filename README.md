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
