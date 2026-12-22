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
