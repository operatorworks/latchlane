# DigitalOcean handoff

Run `infra prepare` for the recorded backend and check its public output.
Use the external archive and protected backend instructions in the
[DigitalOcean README](../../../../infra/digitalocean/README.md). For the
operator's review, confirm that the account-wide tag matching the chosen hub
name does not already exist before a fresh deployment. If it exists, stop for
operator reconciliation. Keep that tag exclusive to this hub. Present the target
account, backend, resource changes, replacements, cost and network exposure. Wait for explicit authorization
of that exact plan. A change requires fresh authorization.

After the operator deploys, compare the exported `overlay_hub_address` to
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
