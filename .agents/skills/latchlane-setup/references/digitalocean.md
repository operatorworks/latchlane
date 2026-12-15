# DigitalOcean handoff

## New managed hub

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

After any owner-authorized out-of-band firewall SSH-rule edit, follow the README's
Pulumi recovery drift procedure before later updates: privately capture
`latchlane_pulumi pulumi --cwd "$PULUMI_DIR" refresh --preview-only --diff --stack "$STACK"`
in fresh 0700 attempt storage with 0600 diagnostics. Stop on failure or unexpected
resources. Default preview/up may otherwise miss live drift when desired inputs
still match the old checkpoint. State refresh requires explicit owner review
and authorization, then interactive refresh of only the matching reviewed state,
without `--yes` or `--skip-preview`; it does not update cloud resources. Keep
provider bodies, raw JSON, traces and credentials private, using the README's
fixed safe public failure messages. After approved refresh, invalidate old
receipts, recapture full JSON/bootstrap and reapprove immutable bindings before
any update. After reconciliation, repeat live public SSH allowlist, succeeded
status, empty pending changes, exclusive tag membership and all attachment
checks, including on an existing hub. Before new or replacement Droplet approval
and deployment, recheck the selected region's actual account default VPC:
both engines omit a VPC ID. Existing hubs require checks of their actual
attached VPC routes.

## Existing hub and shared host administration

Use [infra README](../../../../infra/digitalocean/README.md) and the
[existing hub runbook](../../../../docs/existing-droplet-hub.md). Run prepare for
the recorded backend and target with explicit keys/ID as applicable. Existing
mode registers no managed resources; it never changes attributes, backups,
weekly schedule, tags or firewall associations. Empty firewall_id means no
managed firewall. Inspect exact source/input/action hashes and account/backend/
recorded-target identity. Stop on destroy/replace, managed resources in existing
mode, mode switching or unknown actions. Await the owner's exact authorization through
the infra owner before any apply, including lookup-only output recording.

Preflight is GET-only and fixed read-only owner SSH. Inspect all firewall pages
and direct/tag selection; the named applicable firewall must cover roaming IPv4
UDP 51820. Covered means zero writes. If absent, stop for an approved additive
operator POST of only that rule, with fresh before/after ordered-rule evidence.
No whole-firewall replacement, import, second firewall, attach/detach or retag.

Host install and SSH hardening are separate approvals. Missing admin on first
install is expected. Verify recovery access; after account creation
verify fresh admin login and both non-root site deployment workflows before
hardening. Root-only recovery or unverified deployment leaves hardening pending.
Reject incompatible foreign/Docker drops; do not change foreign chains/global
loaders. Preserve TCP 80/443, websites, deployments and backups.

Compare hub_overlay_address from CLI with IaC overlay_hub_address. Owner has
full recovery sudo; routine admin can use only the fixed wrapper verbs. Verify
arbitrary sudo fails. No raw wg config diagnostics. Reconcile partial failure
with the original engine and protected journal; retain desired revocations. For
host rollout recovery, follow [Update and revoke](../../../../docs/solo-quickstart.md#update-and-revoke).

Run `latchlane infra validate-inputs --inputs "$INPUTS" --json` into the
protected external `$INPUTS_VALIDATION` record. Keep the original byte hash;
plan Terraform from its complete `effective_inputs` as documented in the infra
README. Pass `--inputs "$INPUTS" --validation "$INPUTS_VALIDATION"` to action
inspection, preflight and request preparation. Reject effective-plan overrides
and original-byte mismatches; no Go/CLI installation is needed remotely.

The established nonroot owner requires NOPASSWD full repair sudo for `sudo -n`.
Root staging leaves nonroot recovery and hardening pending. Pending firewall
reconciliation never authorizes an additive write: freshly prove configured
coverage absent and obtain separate approval. Follow the
[canonical owner and firewall procedure](../../../../docs/existing-droplet-hub.md#read-only-cloud-and-host-preflight).

For each preflight refresh, follow the runbook's fresh external capture directory
and clear `CURRENT_REPORT` before invocation. Select that attempt's report only
after success (or explicit review/approval of its tools-only blocker). Captures
are immutable; request preparation verifies the report's evidence hashes. Never
feed an older report to preparation after a failed refresh. Routine wrapper
sudo grants require effective NOPASSWD and NOSETENV on every fixed verb.
