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
preserving the `.tfvars.json` suffix, and set `INPUTS` to that absolute path.
Before any planning, require the snapshot's exact `overlay_cidr` string to equal
`overlay_cidr` from the active CLI `peer list --json`; a hub-address comparison
alone cannot distinguish different prefix lengths with the same network base.
Bind this checked snapshot to the input digest, reviewed source and account.
Record its SHA-256 before validation and planning; recheck it when reviewing
the plan and before approval and apply. Keep this file immutable through
validation and planning, and use the reviewed CLI and source. Supply credentials
privately
through the provider environment or a credential manager. Verify the account,
SSH egress, VPC route overlap, key ownership, size availability and cost before
approving deployment. Before a fresh deployment, confirm that the account-wide
tag matching the chosen hub name does not already exist. If it exists, stop for
operator reconciliation. Keep that tag exclusive to this hub. A key already
registered to the account may need an operator-led reconciliation. The SSH identity has full hub administration.

| Stage | Terraform | Pulumi Go |
| --- | --- | --- |
| Set private storage | Export an absolute external `TF_DATA_DIR`; set absolute external `STATE`, `WORKSPACES` and `PLAN` paths because `-chdir` changes relative path resolution. Keep all storage owner-only, with state, plans and backups on encrypted storage. | Export `PULUMI_BACKEND_URL=file://ABSOLUTE_BACKEND`, `PULUMI_CONFIG_PASSPHRASE_FILE=ABSOLUTE_PASSPHRASE_FILE` and `LATCHLANE_IAC_INPUTS="$INPUTS"`. Keep the owner-only passphrase file separate from the backend and retain the protected stack config. |
| Initialize | `terraform -chdir="$TF_DIR" init -backend-config="path=$STATE" -backend-config="workspace_dir=$WORKSPACES"` | `pulumi --cwd "$PULUMI_DIR" stack init "$STACK" --secrets-provider passphrase` |
| Review | Run the isolated Bash validation and planning block below. | `pulumi --cwd "$PULUMI_DIR" preview --diff --stack "$STACK"` |
| After explicit authorization | `terraform -chdir="$TF_DIR" apply "$PLAN"` | `pulumi --cwd "$PULUMI_DIR" up --diff --stack "$STACK"` and confirm only if its interactive preview matches the reviewed plan. |
| Read a public output | `terraform -chdir="$TF_DIR" output -raw "$NAME"` | `pulumi --cwd "$PULUMI_DIR" stack output "$NAME" --stack "$STACK"` |

Run Terraform validation and planning in this explicit Bash subprocess (the
three arguments are the snapshot, working directory and saved plan paths). It removes all
inherited `TF_VAR_*` and `TF_CLI_ARGS*` without printing their values or changing
the parent environment or provider credentials. The shared decoder accepts
omitted optional inputs; this isolation ensures Terraform uses the same defaults
rather than inherited overrides. Use only the checked snapshot: no additional
variable files, automatic variable files in the working copy, or command-line
variable overrides. Keep initialization and other Terraform commands free of
unreviewed CLI argument injections too.

```sh
bash -c '
  unset "${!TF_VAR_@}" "${!TF_CLI_ARGS@}"
  latchlane infra validate --inputs-file "$1" --json &&
    terraform -chdir="$2" plan -input=false -var-file="$1" -out="$3"
' latchlane-plan "$INPUTS" "$TF_DIR" "$PLAN"
```

Terraform local state is plaintext. Pulumi encrypts secret values while file
permissions and disk encryption protect stack metadata. Keep the same reviewed
source, inputs, backend and account through deployment. Require fresh explicit
authorization for changes, replacements and destruction. After a partial
deployment, retain state and reconcile the provider resources with the same
engine before proceeding.

Outputs are strings named `hub_public_ipv4`, `hub_endpoint`, `droplet_id`,
`firewall_id`, and `overlay_hub_address`. Follow the hub and phone enrollment
steps in the [solo quickstart](../../docs/solo-quickstart.md).

Before enrollment or config transfer, the operator must read the returned
`firewall_id` (for example, `doctl compute firewall get "$FIREWALL_ID" --output json`)
and verify attachment to the returned `droplet_id`, including the Droplet's
actual membership in the exclusive hub tag. Require status `succeeded`, empty
`pending_changes`, and exactly the reviewed public SSH CIDRs on TCP 22 and
WireGuard inbound rule on UDP 51820. Do not infer attachment from a successful
apply: the [pinned provider create path](https://raw.githubusercontent.com/digitalocean/terraform-provider-digitalocean/v2.109.0/digitalocean/firewall/resource_firewall.go)
reads status without waiting for the subsequently tagged Droplet. The
[doctl firewall reference](https://docs.digitalocean.com/reference/doctl/reference/compute/firewall/get/)
describes status and pending changes. Failed, waiting, pending or mismatched
results mean STOP and explicit operator reconciliation; never automatically apply.

## Offline verification

Run the same offline gate as CI from the project root. Terraform initialization
downloads the locked provider. Terraform uses mock data and Go uses the Pulumi
mock monitor.

```sh
bash infra/digitalocean/verify-offline.sh
```
