# Solo quickstart

On macOS, every volume containing state or exported artifacts (including their
ancestors) must enforce file ownership. Volumes with “Ignore ownership on this
volume” enabled are rejected, even when the final object's mode appears private.

On supported operating systems, state storage must support atomic no-replace publication. Supported
local storage is recommended.

Put the `latchlane` binary on your `PATH`. Choose an absolute state directory
outside every checkout, using its physical path if an ancestor has a symlink.
The guard checks ancestor Git markers and the current Git worktree, including
native Git discovery from the current directory when Git is available and
explicit environment declarations. Owners must also exclude externally declared
worktrees known only to other invocations and must never later initialize Git
over private storage; there is no global worktree discovery guarantee.
Real ancestors must be owned by root or the current user; nonsticky ancestors
must not be group/world writable. Choose a protected location.
Use dedicated, initially empty storage: without valid state, initialization refuses
existing artifacts or unrelated entries. Only `.lock` and non-authoritative
`.latchlane-*` interrupted-publication stages are allowed and preserved.
Disk encryption protects the owner-only state and exports at rest. The default
overlay is `10.231.77.0/24`. Check local routing tables, VPNs, spoke networks and the
actual account regional default DigitalOcean VPC for the selected region.
Both engines omit a VPC ID; identify and check that default, rather than a
custom VPC. Recheck the default before approving or deploying any new or
replacement Droplet. For an existing hub, check its actual attached VPC routes.
Check whether the phone can run the needed VPNs
simultaneously. The profile routes overlay IPv4 traffic only and leaves
the default route, IPv6 and resolver alone.

## Initialize and prepare public inputs

Choose `IAC=terraform` (default) or `IAC=pulumi`. Set `STATE_DIR`, `CIDR`,
`HUB_NAME`, `SSH_PUBLIC_KEY_FILE` and `ADMIN_CIDR` to the reviewed values.
Use the public egress IPv4 CIDR for SSH (prefer /32), and repeat
`--admin-cidr` for additional egress networks. Defaults are NYC3,
`s-1vcpu-2gb` and a $20 monthly cap before tax and egress. Optional flags
include `--region`, `--size`, `--max-monthly-usd` and `--alert-email`.
Before supplying an alert recipient, confirm its eligibility and verification
for the chosen team/service under the [Insights notification requirements](https://docs.digitalocean.com/products/insights/how-to/manage-alerts/)
and [limits](https://docs.digitalocean.com/products/insights/details/limits/);
team membership alone is neither required nor sufficient. Leave it empty to omit
alerts, or stop until confirmed. Offline syntax validation cannot establish
recipient eligibility or delivery.

Also check Docker routes. Set `CIDR=10.77.0.0/24`
explicitly for the Spark/Deck deployment. Keep Tailscale for recovery until separately
approved cutover. Linux onboarding follows [Linux peers](linux-peers.md);
existing targets follow [existing hub](existing-droplet-hub.md).

Collect `$IAC`, `$HUB_NAME`, `$CIDR`, `$ADMIN_CIDR`, routine
`$SSH_PUBLIC_KEY_FILE` and a **distinct** `$OWNER_SSH_PUBLIC_KEY_FILE` for a new
host. The owner identity retains full repair sudo; routine admin is restricted.
Optional new-only flags include `--extra-tag` and `--alert-email`.
Extra tags may select externally owned firewalls; review all effective rules.

```sh
umask 077
latchlane_cli() { latchlane --state-dir "$STATE_DIR" --non-interactive "$@"; }
(
latchlane_cli init --tier solo --iac "$IAC" --overlay-cidr "$CIDR" --json &&
latchlane_cli infra prepare --iac "$IAC" --name "$HUB_NAME" --target new \
  --owner-ssh-public-key-file "$OWNER_SSH_PUBLIC_KEY_FILE" \
  --ssh-public-key-file "$SSH_PUBLIC_KEY_FILE" --admin-cidr "$ADMIN_CIDR" --json &&
python3 - "$STATE_DIR/iac/inputs.tfvars.json" "$CIDR" <<'PYTHON'
import json
import sys
with open(sys.argv[1]) as source:
    inputs = json.load(source)
if inputs["overlay_cidr"] != sys.argv[2]:
    raise SystemExit("prepared overlay differs from reviewed deployment range")
PYTHON
)
```

Continue only after initialization succeeds and you inspect every overlap
warning in its result. Verify whether each warning is an intentional overlap
with your own active Latchlane interface and lease or a conflicting LAN, VPN or
VPC route. A recorded lease alone does not prove interface provenance. Resolve
actual routing conflicts; a verified intentional own-tunnel overlap does not
require teardown or rekeying.



Inspect every warning from input preparation with the same distinction, and
check unexpected overlaps before planning. Resolve actual routing conflicts,
then follow the
[DigitalOcean deployment procedure](../infra/digitalocean/README.md#prepare-an-external-working-copy)
to snapshot the inputs, require its exact `overlay_cidr` to equal the active
`latchlane_cli peer list --json` value before any planning, and bind that checked snapshot
to the digest, source and account review. Use its command helpers for every
lifecycle step, including Terraform workspace `default` and Pulumi confirmation
isolation, then review and authorize the plan and read
`hub_endpoint` and `overlay_hub_address`.

## New hub verification and recovery

For new targets, before enrollment or transferring any config, follow the DigitalOcean procedure
to list all firewalls by returned `droplet_id` and require exactly the reviewed
dedicated `firewall_id` (additional attachments mean STOP for explicit owner
reconciliation), then verify actual hub tag membership, status `succeeded`, empty `pending_changes`, and exactly the
reviewed public SSH CIDRs and WireGuard inbound rules. A successful apply alone
does not establish attachment. Pending, failed or mismatched results mean STOP
for explicit operator reconciliation.

Verify the SSH host key through a trusted channel and plan console recovery.
Normal Droplet Console uses SSH; it is not out-of-band recovery. The locked,
key-only admin has no local console password. For out-of-band Recovery Console
login, follow the official DigitalOcean root-password reset procedure only with
explicit operator authorization in the control panel, including the forced
password change; use the official recovery ISO procedure if needed. Keep the
password private. Repair the admin key/config with root/password SSH still
disabled. Validate sshd policy before reload, then recheck admin SSH, sudo and
firewall access. Record in-guest key repairs as temporary drift: they do not
change the bootstrap used for a future hub. Stop before later IaC changes until
the recovery and any replacement have been reviewed and explicitly authorized.

Changing the routine admin public key changes bootstrap `user_data`; changing
the owner public key also changes Droplet `ssh_keys`. Both are replacement fields in the locked Terraform provider and
Pulumi SDK. Inspect the replacement plan/preview and obtain explicit owner
authorization before reconciling repaired keys into IaC. A replacement has a
new endpoint and SSH host identity, and starts with no installed WireGuard
guest profile. An old lost key will not grant access to the new hub; verify
possession of the private key matching its reviewed bootstrap public key.

For an authorized replacement, preserve authoritative CLI state, WireGuard
keys, peers and address leases; do not reinitialize or rekey every peer.
Follow the deployment procedure with reviewed key/bootstrap inputs. Verify the
new SSH host key through a trusted channel, returned endpoint, firewall and
exact `overlay_cidr` against active CLI state, as well as the hub address.
Render the current hub revision and use **Update and revoke** below for protected
transfer, digest checks, durable first installation and service start. Set
`ENDPOINT` to the returned endpoint, re-render each active client's profile and
replace each installed client profile (or re-export a protected QR). Verify
the full active public peer set, actual handshakes and overlay connectivity
from retained clients, including revoked-client exclusion where applicable.
Keep any temporary recovery drift recorded until reconciliation is complete;
stop on unexpected replacement or identity changes.

As `latchlane-owner`, confirm `cloud-init status --wait`, `sudo -n true`,
VPC routes, `sysctl net.ipv4.ip_forward` and `sudo nft list table inet latchlane`.
Confirm TCP 22 is blocked on wg0. Compare the IaC `overlay_hub_address`
with `hub_overlay_address` from `latchlane_cli peer list --json`. Set `ENDPOINT` from
`hub_endpoint`.

Continue only if the entire block succeeds. Initialization and the prepared
CIDR (copied by prepare from stored state) must both match the reviewed
`$CIDR`. An existing state
with another range requires owner review and a separate new protected state
directory; do not reinitialize, reset or migrate it. Keep state separate per
engine and target.

Resolve overlap warnings. Existing targets omit owner input and use
`--target existing --existing-droplet-id "$EXISTING_DROPLET_ID"` instead.
Follow the [external deployment procedure](../infra/digitalocean/README.md#prepare-an-external-working-copy)
and obtain approval for the exact source/input/plan/cost. Use separate state
for each engine and target; never flip a provisioned stack into existing mode.

## Install the hub and enroll devices

Verify console recovery and SSH host key through a trusted channel. New hosts
use cloud-init; the owner checks completion, separate owner/admin key accounts,
restricted effective sudo and policy. Existing hosts use the separately approved
[preflight/installer](existing-droplet-hub.md). Foundation hosts cannot enter that installer directly. The old foundation
has an enabled global loader, an unclaimed table, backups disabled and no
separate repair owner. A separate owner-approved migration outside this
implementation must establish a distinct nonroot full-sudo owner, weekly cloud
backups, and an independently reviewed host policy/loader handoff satisfying
all preflight guards. Keep the original cloud stack; do not switch its target.
Reconcile original-stack ownership of those settings separately before any
later apply. The installer never claims a legacy table, changes global loaders
or enables cloud backups. Re-running cloud-init is not a migration. Ordinary admin sudo must deny `true`
and arbitrary commands. Compare IaC `overlay_hub_address` with `peer list`
`hub_overlay_address`; set `$ENDPOINT` privately from `hub_endpoint`.

```sh
latchlane_cli peer add phone --json
latchlane_cli peer add crew --json
latchlane_cli render hub --json
latchlane_cli render peer crew --endpoint "$ENDPOINT" --json
```

Use the protected transfer, digest and durable installation procedure below for
the first hub profile as well. Enable and start through the fixed admin wrapper.
Its managed dependency requires a
successful firewall start before the tunnel can start. Never put the config into
a prompt, diagnostic transcript or screenshot.

The terminal must first report normal screen mode, then confirm entry into an
isolated alternate screen before QR cells are displayed. An existing alternate
screen or unanswered or unsupported confirmation requires the
protected PNG option below. Recording terminals and terminals that falsely
report isolation remain an owner trust boundary. Signal cancellation bounds
terminal I/O cleanup and restores input mode even when output is blocked. If
the terminal cannot accept output, cleanup escape sequences may not reach it;
screen clearing cannot then be guaranteed. A killed creation can leave
protected `.latchlane-*` staging entries, including empty directories or lock
files. These are non-authoritative and are never adopted as state. Preserve
them for explicit owner inspection; there is no automatic recursive cleanup.

In an unrecorded local terminal, use the official iOS or Android WireGuard
app and scan the profile.

Set `$HUB_PROFILE` to the protected rendered hub filename and confirm its CLI
revision is current. One admin rolls out at a time; use a fresh transfer directory for each render. `$HUB_SSH` is the restricted routine account.

```sh
hub_transfer= &&
{
python3 -I -c 'import os,stat,sys; s=os.lstat(sys.argv[1]); assert stat.S_ISREG(s.st_mode) and s.st_uid == os.geteuid() and stat.S_IMODE(s.st_mode) == 0o600' "$HUB_PROFILE" &&
hub_transfer_candidate=$(ssh "$HUB_SSH" 'umask 077 && mktemp -d .latchlane-transfer.XXXXXXXXXX') &&
python3 -I -c 'import re,sys; assert re.fullmatch(r"\.latchlane-transfer\.[A-Za-z0-9]{10}", sys.argv[1])' "$hub_transfer_candidate" &&
hub_transfer=$hub_transfer_candidate &&
scp -p "$HUB_PROFILE" "$HUB_SSH:$hub_transfer/wg0.conf" &&
ssh "$HUB_SSH" "test -d '$hub_transfer' && test ! -L '$hub_transfer' && test -O '$hub_transfer' && test \"\$(stat -c %a '$hub_transfer')\" = 700 && test -f '$hub_transfer/wg0.conf' && test ! -L '$hub_transfer/wg0.conf' && test -O '$hub_transfer/wg0.conf' && test \"\$(stat -c %a '$hub_transfer/wg0.conf')\" = 600 && sudo -n /usr/local/sbin/latchlane-admin install < '$hub_transfer/wg0.conf'" &&
hub_status=$(ssh "$HUB_SSH" 'sudo -n /usr/local/sbin/latchlane-admin enable >/dev/null && sudo -n /usr/local/sbin/latchlane-admin start >/dev/null && sudo -n /usr/local/sbin/latchlane-admin status') &&
printf '%s\n' "$hub_status" | python3 -c 'import json,sys; s=json.load(sys.stdin); sys.exit(0 if s.get("rollout") == "applied" and s.get("interface_present") is True and s.get("table_present") is True else 1)' &&
ssh "$HUB_SSH" "rm -- '$hub_transfer/wg0.conf' && rmdir -- '$hub_transfer'" &&
printf '%s\n' "$hub_status"
}
```

For file enrollment, use `latchlane_cli peer qr phone --endpoint "$ENDPOINT" --output
"$STATE_DIR/phone.png"`. An existing PNG is never overwritten and may describe a
different peer or profile. After a directory-sync failure, retry the same path
to confirm durability. Retain and privately verify the file, or explicitly
remove it before re-exporting. Keep the PNG protected until scanning, then remove
it and any copies. Activate the phone profile and generate traffic. Check sanitized handshake data with
`sudo -n /usr/local/sbin/latchlane-admin show` on the hub, test overlay reachability
against a known endpoint and confirm ordinary internet still uses its normal
route. Keep HTTPS and application authentication. The hub authenticates peer
keys and forwards decrypted traffic inside the overlay. A compromised hub
or authorized peer can reach services exposed to it.

## Owner validation and rollout safeguards

The following manual procedure applies to owner maintenance of foundation hosts.
For the new restricted-wrapper hosts and existing targets, use **Update and revoke**
below. The wrapper performs bounded validation, durable installation and live
membership checks. In both paths, verify the source digest and complete public peer
set against current CLI intent; never treat a partial transfer as a successful rollout.

After a peer change, render a fresh hub config from the current revision.
For a lost phone, run `latchlane_cli peer remove phone --yes --json` and enroll its
replacement under a new, unused name such as `phone2`. Clean up copied
profiles and QR images separately. Preserve protected canonical state.

Complete one hub update or revocation at a time. Render and stage the latest
desired revision after the previous rollout finishes. Discard any candidate
staged before a later peer change.

For both first installation and updates, render the latest revision with
`latchlane_cli render hub --json` and record its revision. Before transferring anything,
compute SHA256 of the freshly rendered `"$STATE_DIR/rendered/wg0.conf"`.
Read `latchlane_cli peer list --json`, require its revision to match the rendered revision,
and save the complete sorted active `peers[].public_key` set as expected public
metadata. Serialize all peer changes and rollouts through completion, including
these reads; if the revision changes, discard the candidate and start again.
Digests, revisions and public peer sets are safe metadata; profiles are private.

Transfer the candidate and expected metadata directly over verified SSH/SCP as
`latchlane-admin`, into an owner-only temporary directory under umask 077.
Require the transfer command to exit successfully. A syntactically valid partial
transfer can omit entire peers, so validation alone is insufficient. As root,
create a fresh root-owned 0700 scratch directory whose absolute path is `SCRATCH`.
Copy the candidate into it as `wg0.conf`, with root ownership and mode 0400,
and remove the admin transfer copy. Check the staged candidate's SHA256 against
the source digest obtained above, and stop on any mismatch. Keep this checked
candidate unchanged for the remainder of the rollout. Do not accept a digest
computed only from the transferred copy as evidence of a complete transfer.

Run the following as root after creating scratch. Pre-create every private
capture with mode 0600 before running commands; umask alone does not fix an
existing file's permissions. Use only this fresh root-owned scratch directory.

```sh
umask 077
for capture in stripped.conf strip.stderr validate.stdout validate.stderr sync.stdout sync.stderr; do
  install -m 0600 /dev/null "$SCRATCH/$capture" || exit 1
done
if ! wg-quick strip "$SCRATCH/wg0.conf" >"$SCRATCH/stripped.conf" 2>"$SCRATCH/strip.stderr"; then
  printf '%s\n' 'Profile stripping failed; rollout is pending.' >&2
  exit 1
fi
```

Create a temporary WireGuard interface in an isolated network namespace for
validation. Set `VALIDATION_NS` and `VALIDATION_IFACE` to its names. Protect both
streams: malformed private key text can appear in `wg setconf` diagnostics.

```sh
if ! ip netns exec "$VALIDATION_NS" wg setconf "$VALIDATION_IFACE" "$SCRATCH/stripped.conf" \
    >"$SCRATCH/validate.stdout" 2>"$SCRATCH/validate.stderr"; then
  printf '%s\n' 'Profile validation failed; rollout is pending.' >&2
  exit 1
fi
```

Remove the validation namespace on success or failure. Never display or paste
any captures into a transcript; handle failures privately and remove captures
with scratch once handled. Before installation, recheck the candidate's SHA256
against the original source digest and confirm the desired CLI revision has not
changed. Do not regenerate or edit the checked candidate or stripped file between
validation and application.

Install the checked candidate as root, mode 0600, into a new temporary file in
root-owned 0700 `/etc/wireguard`. Check that installed temporary file's SHA256
against the same source digest, fsync the file, rename it over
`/etc/wireguard/wg0.conf` on the same filesystem and fsync the directory.
Require every step to succeed. Keep the newly installed revision durable even
if live synchronization fails. For a running hub, apply the validated stripped
candidate with both streams protected:

```sh
if ! wg syncconf wg0 "$SCRATCH/stripped.conf" >"$SCRATCH/sync.stdout" 2>"$SCRATCH/sync.stderr"; then
  printf '%s\n' 'Synchronization failed; rollout or revocation is pending.' >&2
  exit 1
fi
```

For first installation, start the service after durable installation instead.
After synchronization or first start, compare the **full sorted public peer
set** from `wg show wg0 peers` against the expected active CLI set, including
when the expected set is empty. A missing unrelated peer is a failed rollout,
just as an unexpected peer is. Recheck the CLI revision, then remove scratch and
all captures once handled. Never print stripped profiles or private diagnostics.

If synchronization fails, report pending rollout or revocation, retain the
durable revision and retry toward it using the SSH recovery path. Avoid a
rollback that would restore revoked access. Revocation is complete once
the latest revision is durable and the full live peer set matches the expected
active CLI set, including absence of the retired peer. During
acceptance, restart the service once, confirm the peer remains absent and
verify the removed device loses access. On teardown, disable the tunnel
and service before removing configuration, and leave other VPNs alone.

`install` consumes stdin, validates/rebuilds bounded grammar, pins the hub key,
durably replaces the fixed config and syncs only if wg0 exists. It never
starts an inactive tunnel automatically. Revocations stop wg0 before replacement
to prevent a killed rollout from leaving removed peers live; the subsequent
fixed start command resumes the durable desired revision. No arbitrary privileged filename,
wg-quick hook, `wg showconf` or generic sudo is accepted. Owner operations use
`$OWNER_HUB_SSH`, never the routine key. Canonical state and rendered files stay
protected on the admin machine. The validated fresh relative transfer path is
routine-owned and mode 0700; a previous fixed `.latchlane-transfer` path is never
used. The caller's `hub_transfer` is cleared at entry and set only after validating this
attempt's creation result, before copying. On failure retain this attempt's
private transfer and that exact cleanup receipt for diagnosis. Before
retry, record its validated path privately and remove only its `wg0.conf` and
then its empty directory with routine-account `rm --` and `rmdir --`, after
checking ownership, non-symlink type and modes as above. Never follow a previous
symlink or recursively clean a transfer directory. A retry creates another fresh
directory; success cleans only the current transfer.

For phones, generate a **new .png file under state** with an explicit output:

```sh
latchlane_cli peer qr phone --endpoint "$ENDPOINT" --output "$STATE_DIR/phone.png"
```

The owner views/scans it locally using the official WireGuard app, away from
recording; never display it in an agent transcript. Remove the PNG/copies after
scanning. Use `sudo -n /usr/local/sbin/latchlane-admin show` for sanitized
handshake freshness/counters, then verify overlay reachability and ordinary
internet routing. Keep application authentication and HTTPS. An authorized
peer or compromised hub can reach services exposed to the overlay.

## Update and revoke

Remove a lost peer with `latchlane_cli peer remove phone --yes --json`; replacements use
fresh identities. Render the current desired hub revision and repeat the
same transfer/install flow. Do not run raw wg-quick strip or restore an older
config. `status` distinguishes unit enabled/active, actual wg0, table presence,
desired/live membership fingerprints and rollout state.

On `intended_revision_unconfirmed` (including a failed revocation install with
`rejected_before_replace`), do not start or sync the old revoked or unknown
membership. Render and review the CURRENT intended candidate from protected
canonical state, then repeat conditional install → enable → start → status.
If current intent cannot be proved, keep the tunnel safely down and require
owner reconciliation; never restore old revoked configuration.

On `rollout_pending` retain desired config and retry
`sudo -n /usr/local/sbin/latchlane-admin sync` through SSH. On
`replaced_durability_uncertain`, sync recovers persistence only if the config matches
the recorded intended digest. If it differs or intent is unknown, render and
approve a fresh current candidate, then repeat the conditional install flow.
After a successful confirmed sync reports `durable`, inspect status. If
`active: true` and `interface_present: false`, use the fixed
`sudo -n /usr/local/sbin/latchlane-admin restart` to recover the stale active
unit. For an inactive unit, use `sudo -n /usr/local/sbin/latchlane-admin start`. Then run
`sudo -n /usr/local/sbin/latchlane-admin status` and require `applied`.
Sync deliberately leaves a stopped wg0 stopped. Never roll back to revoked membership. Revocation is complete only when durable
and live membership exclude the peer and an approved restart preserves denial.
During acceptance restart via the wrapper and recheck device access. Teardown
stops/disables wg0 before removing only owned assets; shared forwarding,
packages, workloads and externally owned cloud rules remain owner-managed.

A direct reload of `90-latchlane.conf`, including `sysctl --system`, deliberately
resets forwarding to 0 without propagating systemd restarts. Services can still
show active while forwarding is disabled; this is fail-closed behavior. After
such a reload, on new hosts, the owner recovers with `sudo systemctl restart nftables`, then restarts
`wg-quick@wg0` when its dependency lifecycle has stopped it. Require
`sysctl net.ipv4.ip_forward` to report 1 and inspect the expected latchlane nft
policy (forward default drop, only overlay-to-overlay traffic on wg0 allowed,
and TCP 22 blocked on wg0) before repeating live service and peer acceptance. After updates or
revocation, also recheck current live peer membership, reachability for retained
peers and loss of access for revoked peers. Restarting nftables restores its
managed forwarding lifecycle; it does not reapply unrelated sysctl settings.

## Connect your phone to Crew

Use an existing trusted HTTPS hostname that resolves on the phone to
the Crew server's Latchlane overlay IPv4 address. Transfer the protected
Crew profile directly, install it using the server's WireGuard tooling
and verify its overlay address and hub handshake. The existing HTTPS
listener and host firewall must admit the phone on TCP 443 over WireGuard.
The Crew loopback gateway stays behind that HTTPS listener.

Use a certificate valid for the hostname and trusted by the phone. An
operator-owned resolver can return the overlay address, or an existing
A record can use the private address if the phone's resolver permits it.
DNS rebinding protection may strip private answers. When existing
certificate tooling needs to issue for an overlay-only hostname, a method
such as DNS-01 avoids public ingress. The operator supplies DNS, the HTTPS
listener, trusted certificate and existing Crew configuration.

With the phone tunnel enabled, open the trusted HTTPS server address
with normal certificate validation, pair with a fresh ten-minute
invitation and open a Crew view. Confirm the phone resolves the hostname
to the Crew overlay IP and use overlay-only reachability or correlated
WireGuard and overlay-side evidence to verify the route. Disable the
phone tunnel and confirm the endpoint fails with no other route to the
overlay. Keep the invitation, keys and profiles out of transcripts.

An existing working public HTTPS Crew endpoint remains a fallback. It
uses the phone's normal route and preserves its existing public exposure.
Only the verified overlay path satisfies over-tunnel acceptance.
