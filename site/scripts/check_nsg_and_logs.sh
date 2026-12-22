#!/usr/bin/env bash
set -euo pipefail
RG="${1:-rg-interview-lab-01}"
VM="${2:-vm-ubuntu-lab01}"
az network nsg list -g "$RG" -o table
az vm get-instance-view -g "$RG" -n "$VM" --query "instanceView.statuses" -o table
