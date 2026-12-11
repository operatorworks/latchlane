# DigitalOcean solo hub

Use one deployment engine for a hub. Both engines create a dedicated tag,
Ed25519 SSH key registration, IPv4 firewall, Ubuntu Droplet, and optional disk
and memory alerts. Both consume the public JSON produced by
`latchlane infra prepare` and render the same cloud-init policy.

## Prepare an external working copy

Set `SOURCE_SHA` to the reviewed commit and `WORKDIR` to a new absolute 0700
directory outside Git. Keep the archive, inputs and plan together for review.

```sh
umask 077
git archive "$SOURCE_SHA" | tar -x -C "$WORKDIR"
TF_DIR="$WORKDIR/infra/digitalocean/terraform"
PULUMI_DIR="$WORKDIR/infra/digitalocean/pulumi"
```

Copy the generated public inputs to an owner-only file for this deployment
and set `INPUTS` to that absolute path. Record its SHA-256 when reviewing the
plan and recheck it before approval and apply. Supply credentials privately
through the provider environment or a credential manager. Verify the account,
SSH egress, VPC route overlap, key ownership, size availability and cost before
approving deployment. A key already registered to the account may need an
operator-led reconciliation. The SSH identity has full hub administration.

| Stage | Terraform | Pulumi Go |
| --- | --- | --- |
| Set private storage | Set external `TF_DATA_DIR`, `STATE`, `WORKSPACES` and `PLAN` paths. Keep state and backups on encrypted storage. | Export `PULUMI_BACKEND_URL=file://ABSOLUTE_BACKEND`, `PULUMI_CONFIG_PASSPHRASE_FILE=ABSOLUTE_PASSPHRASE_FILE` and `LATCHLANE_IAC_INPUTS="$INPUTS"`. Keep the owner-only passphrase file separate from the backend and retain the protected stack config. |
| Initialize | `terraform -chdir="$TF_DIR" init -backend-config="path=$STATE" -backend-config="workspace_dir=$WORKSPACES"` | `pulumi --cwd "$PULUMI_DIR" stack init "$STACK" --secrets-provider passphrase` |
| Review | `terraform -chdir="$TF_DIR" plan -input=false -var-file="$INPUTS" -out="$PLAN"` | `pulumi --cwd "$PULUMI_DIR" preview --diff --stack "$STACK"` |
| After explicit authorization | `terraform -chdir="$TF_DIR" apply "$PLAN"` | `pulumi --cwd "$PULUMI_DIR" up --diff --stack "$STACK"` and confirm only if its interactive preview matches the reviewed plan. |
| Read a public output | `terraform -chdir="$TF_DIR" output -raw "$NAME"` | `pulumi --cwd "$PULUMI_DIR" stack output "$NAME" --stack "$STACK"` |

Terraform local state is plaintext. Pulumi encrypts secret values while file
permissions and disk encryption protect stack metadata. Keep the same reviewed
source, inputs, backend and account through deployment. Require fresh explicit
authorization for changes, replacements and destruction. After a partial
deployment, retain state and reconcile the provider resources with the same
engine before proceeding.

Outputs are strings named `hub_public_ipv4`, `hub_endpoint`, `droplet_id`,
`firewall_id`, and `overlay_hub_address`. Follow the hub and phone enrollment
steps in the [solo quickstart](../../docs/solo-quickstart.md).

## Offline verification

From the project root, run the following with provider credentials and provider
overrides unset. Terraform initialization downloads the locked provider.
Every Terraform test uses mock data. Go uses the Pulumi mock monitor.

```sh
go test ./infra/digitalocean/...
export TF_DATA_DIR="$(mktemp -d)"
terraform fmt -check -recursive infra/digitalocean/terraform
terraform -chdir=infra/digitalocean/terraform init -backend=false -input=false -lockfile=readonly
terraform -chdir=infra/digitalocean/terraform validate
terraform -chdir=infra/digitalocean/terraform test -no-color
LATCHLANE_TERRAFORM_PARITY=1 go test -count=1 ./infra/digitalocean/...
rm -r "$TF_DATA_DIR"
unset TF_DATA_DIR
```
