# DigitalOcean handoff

Run `infra prepare` for the recorded backend and check its public output.
Use the external archive and protected backend instructions in the
[DigitalOcean README](../../../../infra/digitalocean/README.md). For the
operator's review, require the exact snapshot `overlay_cidr` to equal the active
CLI `peer list --json` value before planning, binding that snapshot to the digest,
source and account review. Use the README command helpers for every lifecycle
step to isolate inherited Terraform workspace/variable/argument/logging and
Pulumi confirmation/option overrides. Include Terraform workspace `default`
in the reviewed identity; require fresh authorization if the interactive
Pulumi preview changes. Keep strict CLI validation and planning on the same
immutable, hash-bound inputs so shared defaults agree. Confirm that the
account-wide tag matching the chosen hub
name does not already exist before a fresh deployment. If it exists, stop for
operator reconciliation. Keep that tag exclusive to this hub. Present the target
account, backend, resource changes, replacements, cost and network exposure. Wait for explicit authorization
of that exact plan. A change requires fresh authorization.

After the operator deploys, follow the README's firewall verification before
enrollment or config transfer: list all firewalls with
`doctl compute firewall list-by-droplet "$DROPLET_ID" --output json` and require
exactly the reviewed dedicated firewall ID; additional attachments mean STOP
for explicit owner reconciliation, with no automatic delete or apply. Also verify
actual exclusive hub tag membership, status `succeeded`, empty `pending_changes`,
and exactly the reviewed public SSH CIDRs and WireGuard inbound rules. Stop on
pending, failed or mismatched results for explicit operator reconciliation;
never automatically apply. Also compare the exported `overlay_hub_address` to
the CLI's `hub_overlay_address`. Have the operator verify console recovery,
SSH host identity, cloud-init, passwordless sudo, actual VPC routes and
nftables before transferring configs. Normal Droplet Console uses SSH, whereas
out-of-band Recovery Console needs local credentials: the key-only locked admin
has none. Only with explicit operator authorization, use the official
DigitalOcean control-panel root-password reset and forced password change for
local console login, or the official recovery ISO procedure if needed. Keep the
password private and repair the admin key/config while root/password SSH stay
disabled. Validate sshd policy before reload; recheck admin SSH, sudo and
firewall. Use the public `hub_endpoint` for peer renders. Reconcile partial deployments with the original engine.
