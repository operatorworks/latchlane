#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
unset "${!DIGITALOCEAN_@}" "${!SPACES_@}" "${!TF_VAR_@}" "${!TF_CLI_ARGS@}" "${!TF_LOG@}"
unset TF_REATTACH_PROVIDERS
# Ignore inherited/persisted test flags and workspace replacements; use module mode
# with the checked-in module graph and sums. Explicit proxy/cache/toolchain values survive.
export GOFLAGS=-mod=readonly GOWORK=off GOENV=off GO111MODULE=on
export TF_WORKSPACE=default
# Ignore explicit and default CLI configuration, including provider dev_overrides.
export TF_CLI_CONFIG_FILE=/dev/null
TF_DATA_DIR="$(mktemp -d)"
export TF_DATA_DIR
trap 'rm -r -- "$TF_DATA_DIR"' EXIT

LATCHLANE_TERRAFORM_PARITY=0 go test ./internal/cli ./infra/digitalocean/...
terraform fmt -check -recursive infra/digitalocean/terraform
terraform -chdir=infra/digitalocean/terraform init -backend=false -input=false -lockfile=readonly
terraform -chdir=infra/digitalocean/terraform validate
terraform -chdir=infra/digitalocean/terraform test -no-color
LATCHLANE_TERRAFORM_PARITY=1 go test -count=1 ./infra/digitalocean/...
