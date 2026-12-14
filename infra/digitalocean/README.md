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

Define these command helpers in your current zsh or Bash shell before using
any lifecycle command below. Each invokes an explicit Bash subprocess with
quoted arguments and leaves the parent environment unchanged. Terraform always
selects the `default` workspace and removes inherited variable, CLI argument,
and debug logging overrides. Pulumi removes inherited confirmation and command
option overrides, including `PULUMI_SKIP_CONFIRMATIONS` and all `PULUMI_OPTION_*`.
Credentials, tool/cache configuration, private storage, the reviewed backend,
stack, inputs path and passphrase file remain available.
The helpers remove `BASH_ENV` before Bash starts so inherited startup code
cannot restore overrides after isolation.

```sh
latchlane_tf() {
  env -u BASH_ENV bash -c '
    unset "${!TF_VAR_@}" "${!TF_CLI_ARGS@}" "${!TF_LOG@}"
    export TF_WORKSPACE=default
    exec "$@"
  ' latchlane-tf "$@"
}
latchlane_pulumi() {
  env -u BASH_ENV bash -c '
    unset PULUMI_SKIP_CONFIRMATIONS "${!PULUMI_OPTION_@}"
    exec "$@"
  ' latchlane-pulumi "$@"
}
```

| Stage | Terraform | Pulumi Go |
| --- | --- | --- |
| Set private storage | Export an absolute external `TF_DATA_DIR`; set absolute external `STATE` and `PLAN` paths because `-chdir` changes relative path resolution. This standalone deployment uses only the root state file in workspace `default`; do not create or select other workspaces. Keep all storage owner-only, with state, plans and backups on encrypted storage. | Export `PULUMI_BACKEND_URL=file://ABSOLUTE_BACKEND`, `PULUMI_CONFIG_PASSPHRASE_FILE=ABSOLUTE_PASSPHRASE_FILE` and `LATCHLANE_IAC_INPUTS="$INPUTS"`. Keep the owner-only passphrase file separate from the backend and retain the protected stack config. |
| Initialize | `latchlane_tf terraform -chdir="$TF_DIR" init -backend-config="path=$STATE"` | `latchlane_pulumi pulumi --cwd "$PULUMI_DIR" stack init --stack "$STACK" --secrets-provider passphrase` |
| Review | Run the isolated validation and planning block below. | `latchlane_pulumi pulumi --cwd "$PULUMI_DIR" preview --diff --stack "$STACK"` |
| After explicit authorization | `latchlane_tf terraform -chdir="$TF_DIR" apply "$PLAN"` | `latchlane_pulumi pulumi --cwd "$PULUMI_DIR" up --diff --stack "$STACK"` and confirm only if its interactive preview matches the reviewed plan. If it changes, stop and obtain fresh operator authorization. |
| Read a public output | `latchlane_tf terraform -chdir="$TF_DIR" output -raw "$NAME"` | `latchlane_pulumi pulumi --cwd "$PULUMI_DIR" stack output "$NAME" --stack "$STACK"` |

Run shared strict validation and planning together on the same immutable,
hash-bound snapshot. The arguments are the snapshot, working directory and
saved plan paths. The shared decoder accepts omitted optional inputs; the
helper ensures Terraform uses the same defaults. Use only the checked snapshot:
no additional variable files, automatic variable files in the working copy,
or command-line variable overrides.

```sh
latchlane_tf latchlane infra validate --inputs-file "$INPUTS" --json &&
  latchlane_tf terraform -chdir="$TF_DIR" plan -input=false -var-file="$INPUTS" -out="$PLAN"
```

Review the saved Terraform plan before authorizing apply. Validated SSH public
keys and the complete cloud-init bootstrap are public and visible in the plan;
malformed SSH key input remains redacted. Bootstrap contains no private
WireGuard material. Keep the saved plan in the protected deployment storage.

Never add `--yes` or `--skip-preview`: the [pinned Pulumi update command](https://github.com/pulumi/pulumi/blob/v3.263.0/pkg/cmd/pulumi/operations/up.go)
can also skip confirmation through the inherited environment, which the helper
clears. Record Terraform workspace `default` alongside the state path as part of
the reviewed deployment identity.

Terraform local state is plaintext. Pulumi encrypts secret values while file
permissions and disk encryption protect stack metadata. Keep the same reviewed
source, inputs, backend and account through deployment. Require fresh explicit
authorization for changes, replacements and destruction. After a partial
deployment, retain state and reconcile the provider resources with the same
engine before proceeding.

The current size, availability and monthly budget gate applies to every plan
or preview, including firewall-only maintenance of an existing hub. If its size
is unavailable or exceeds the approved budget, maintenance planning is blocked.
Do not raise the budget or bypass spend approval to recover access. With
explicit owner authorization, use the provider control panel or `doctl` to
update only the reviewed dedicated firewall's SSH rule to the narrow, currently
observed admin CIDR. Preserve all other rules, tags and attachments; never
automatically broaden access or delete firewalls. A known-good SSH session or
the [Recovery Console procedure](../../docs/solo-quickstart.md) can address guest
access as applicable, but a guest console cannot repair provider-side cloud
firewall rules. Record any authorized recovery change and reconcile it back
into the reviewed inputs and IaC. When the gate can pass, obtain a fresh plan
or preview and explicit authorization before applying the reconciled change.

Outputs are strings named `hub_public_ipv4`, `hub_endpoint`, `droplet_id`,
`firewall_id`, and `overlay_hub_address`. Follow the hub and phone enrollment
steps in the [solo quickstart](../../docs/solo-quickstart.md).

Before enrollment or config transfer, list **all** firewalls attached to the
returned Droplet:

```sh
doctl compute firewall list-by-droplet "$DROPLET_ID" --output json
```

Require exactly one attachment, the reviewed dedicated `firewall_id`.
An additional attachment means STOP for explicit owner reconciliation; never
automatically delete a firewall or apply changes. DigitalOcean combines allow
rules across attached firewalls, with deny rules taking precedence. This
module's dedicated firewall has no explicit deny rules to constrain a broader
allow on another firewall. See the [rule action documentation](https://docs.digitalocean.com/products/networking/firewalls/how-to/configure-rules/)
and [list-by-droplet reference](https://docs.digitalocean.com/reference/doctl/reference/compute/firewall/list-by-droplet/).

The operator must also read the returned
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
