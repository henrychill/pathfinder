#!/usr/bin/env bash
# Loads short-lived credentials from `aws login`, then runs Terraform.
#   ./run.sh            deploys the lab, then runs export, probe and evaluate
#   ./run.sh plan       shows what Terraform would change
#   ./run.sh destroy    tears everything down
set -euo pipefail
cd "$(dirname "$0")"
if [ ! -f terraform.tfvars ]; then
  echo "error: lab/terraform.tfvars not found." >&2
  echo "  cp lab/terraform.tfvars.example lab/terraform.tfvars   # then fill in your 3 member account IDs" >&2
  exit 1
fi
PROFILE="${PATHFINDER_PROFILE:-pathfinder}"
eval "$(aws configure export-credentials --profile "$PROFILE" --format env)"
REPO="$(cd .. && pwd)"
if [ -x "$REPO/.venv/bin/python" ]; then export TF_VAR_python="$REPO/.venv/bin/python"; fi
terraform init -input=false -upgrade >/dev/null
[ $# -eq 0 ] && set -- apply
terraform "$@"
