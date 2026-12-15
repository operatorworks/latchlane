# Existing DigitalOcean hub

Existing mode discovers one droplet by ID and owns **zero cloud resources** in
both Terraform and Pulumi Go. It renders no cloud-init. It never manages the
image, size, region, monitoring, backups, weekly backup policy, tags, SSH keys,
or firewall attachments. `firewall_id=""` means no managed firewall; external
firewalls may still apply. The five string outputs remain identical across
engines. Do not import the droplet or switch a previously provisioned stack
from `new` to `existing`: use separate external state and one engine per hub.

All commands below are owner procedures requiring the approvals described
here. Implementation and mock results do not constitute deployment approval.
Use an encrypted, physical, external 0700 `$STATE_DIR`; protect files at 0600.
Keep credentials, private identifiers, rendered configs and private keys out of
transcripts. `$OWNER_HUB_SSH` identifies the established owner; `$HUB_SSH` is
restricted `latchlane-admin`. Verify SSH host keys through a trusted channel.
Keep owner SSH/console and Tailscale recovery available.

## Prepare and inspect

Review routes on the admin machine, hub VPC, Docker, Spark and Deck, including
LAN `192.0.2.0/24`, CGNAT `100.64.0.0/10` and simultaneous VPNs. This deployment
uses **10.77.0.0/24 explicitly**. The repository default remains
`10.231.77.0/24`. Choose stable owner-approved SSH egress CIDRs.

```sh
umask 077
latchlane_cli() { latchlane --state-dir "$STATE_DIR" --non-interactive "$@"; }
(
latchlane_cli init --tier solo --iac "$IAC" --overlay-cidr 10.77.0.0/24 --json &&
latchlane_cli infra prepare --iac "$IAC" --name "$HUB_NAME" --target existing \
  --existing-droplet-id "$EXISTING_DROPLET_ID" \
  --ssh-public-key-file "$SSH_PUBLIC_KEY_FILE" --admin-cidr "$ADMIN_CIDR" --json &&
python3 - "$STATE_DIR/iac/inputs.tfvars.json" <<'PYTHON'
import json
import sys
with open(sys.argv[1]) as source:
    inputs = json.load(source)
if inputs["overlay_cidr"] != "10.77.0.0/24":
    raise SystemExit("prepared overlay differs from reviewed deployment range")
PYTHON
)
```

Continue only if the entire block succeeds. Initialization and the prepared
CIDR (copied by prepare from stored state) must both match the reviewed
`10.77.0.0/24` deployment. An existing state
with another range requires owner review and a separate new protected state
directory; do not reinitialize, reset or migrate it. Keep state separate per
engine and target.

Omit the owner-key, extra-tag and alert-email options: existing mode rejects
them. Region, size and budget retain input syntax checks but do not become
existing-droplet desired state or invoke availability/price reads. Admin CIDRs
are for SSH review; they cause no cloud writes.

Follow the [external IaC working-copy procedure](../infra/digitalocean/README.md#prepare-an-external-working-copy).
Keep the protected `INPUTS_VALIDATION` record from the shared strict CLI decoder
for the exact original input bytes; all local tools consume its effective defaults.
Record source/input hashes, account, backend and the deployment's immutable
target selection. Use the exact protected strict-input validation and
saved-plan `show -json` / Pulumi `preview --json --show-sames --show-reads` capture commands in that
procedure, then inspect the captured artifact. Inspect before authorizing any apply,
even a lookup-only output recording:

```sh
python3 "$WORKDIR/infra/digitalocean/host/inspect-actions.py" --engine "$IAC" \
  --target existing --recorded-target "$RECORDED_TARGET" \
  --inputs "$INPUTS" --validation "$INPUTS_VALIDATION" "$PLAN_JSON"
# For Pulumi also pass --approval-record "$APPROVAL_RECORD".
```

`RECORDED_TARGET` comes from the deployment record, not a guessed current flag.
Abort on any managed resource, delete, replacement, target/state mismatch or
unknown output format. Inspect account/backend separately; this tool cannot
prove their identity. A safe action summary still requires Matt's approval
through the infra owner of the exact source/input/plan hashes. After partial
failure retain the original engine/state; never destroy shared resources.

## Read-only cloud and host preflight

Ask the infra owner for an early compatibility probe before scheduling an
install, particularly UDP ingress and foreign forwarding drops. Re-run against
the exact source immediately before each approved installation. Supply only a
scoped read credential locally through `DIGITALOCEAN_TOKEN`:

Choose a new external `$EVIDENCE_ROOT` with mode 0700. Each invocation uses a
fresh attempt directory. Clear the selected report before refreshing, and stop
on failure; an earlier immutable report is not the result of a failed refresh.

```sh
CURRENT_REPORT= &&
EVIDENCE_DIR=$(mktemp -d "$EVIDENCE_ROOT/capture.XXXXXXXXXX") &&
python3 "$WORKDIR/infra/digitalocean/host/preflight.py" --hub-ssh "$OWNER_HUB_SSH" \
  --droplet-id "$EXISTING_DROPLET_ID" --firewall-id "$EXISTING_FIREWALL_ID" \
  --inputs "$INPUTS" --validation "$INPUTS_VALIDATION" --evidence-dir "$EVIDENCE_DIR" \
  --website-url "$SITE_ONE_HEALTH_URL" --website-url "$SITE_TWO_HEALTH_URL" \
  --summary-only &&
CURRENT_REPORT="$EVIDENCE_DIR/report.json"
```

The established nonroot owner needs passwordless, noninteractive full root sudo
(NOPASSWD full repair authority): the fresh BatchMode key connection uses
`sudo -n`. Establishing this grant is a separate owner-approved prerequisite;
the installer does not grant it. Routine admin retains only fixed wrapper verbs.
A proven fresh root key connection may stage an approved initial installation
without creating or migrating the owner account. Root-only staging leaves the
nonroot owner, SSH hardening and full acceptance pending. Before hardening,
separately establish and verify the distinct nonroot full-repair owner, fresh
routine admin key login and both nonroot site deployment workflows.

The two owner-supplied URLs must be safe, bounded GET health routes for the
existing websites. Each must return a direct 2xx response; redirects fail and
are never followed. Supply the final health route if a URL redirects. The fixed SSH probe uses owner sudo, inspects only loaded
legacy tables, never loads modules and compares inventories afterward. It
records OS, architecture, kernel/tools, routes, sysctls, listeners, nftables and
legacy rules, Docker networking/published ports, SSH grants and admin access.
Unknown access, enumeration, route or rule semantics block. Foreign drops,
unknown verdicts, global nftables loaders, enforcing/unknown UFW, firewalld or
incompatible Docker policy block deployment. The sole active UFW exception is
the verified packaged disabled `start quiet` oneshot (no overrides, `ENABLED=no`,
and no UFW rules); the installer recollects that read-only proof. Other recipes
require owner review; priority changes cannot override another chain's drop.
Do not change Docker chains, daemon flags, UFW or another host's policy to pass.
Wildcard Docker DNAT on TCP 80/443 and wildcard/overlay listeners require owner
review, including peer exposure. No Caddy listener or TCP 80/443 change is made.

Preflight rejects any nonempty capture directory, including interrupted attempts.
Evidence files publish exclusively, and the report publishes last with SHA-256
bindings checked during request preparation. Retain earlier captures unchanged.
For an explicitly approved tools-only failure, separately inspect this attempt's
report, require every other check true, and explicitly select only this attempt's
report for `--install-packages`; never fall back to a prior report.

Evidence is external and owner-only: `report.json`, `cloud.json`, `host.json`
and `websites.json`. The public summary contains counts/booleans. Inspect the
protected evidence privately. Compare normalized foreign policy, listener,
container, website and deployment baselines after install/reboot; ignore
volatile counters/handles, not structural rule changes. Missing admin on a
first install is expected. A non-root owner key login is required before hardening;
establish that separately if the current owner is root-only. The captured nonroot owner
name and nonzero UID must differ from the routine account and retain root repair
authority. The installer rechecks that identity before any write.

The cloud read enumerates all firewall pages and direct/tag associations.
Coverage must be on the **named applicable existing firewall**: IPv4-wide UDP
51820, a containing range, or API all-ports `"0"`. Another firewall's rule,
restricted home CIDRs or tag/droplet-only sources do not satisfy that check.
When covered, take **no write action**. This is the expected deployment path.
`udp_covered: false` also includes pending or failed firewall reconciliation.
That blocks installation but does not authorize an addition. A fresh read of the
configured rules must prove the rule is absent before any separately approved
additive POST. If configured coverage already exists, preserve it without a
write, wait for reconciliation and recheck.

Missing configured coverage stops installation. After separate approval, the owner:

1. Re-reads all configured rules immediately before writing and proves coverage
   is absent; if coverage exists, preserves it without a write and waits/rechecks
   pending or failed reconciliation.
2. Uses only `POST /v2/firewalls/{firewall_id}/rules` with the single approved
   inbound UDP 51820 rule, `sources.addresses=["$ANY_IPV4_CIDR"]` using the
   operator's reviewed all-IPv4 CIDR value.
3. Re-reads and verifies every original rule and its relative order remain,
   with only the approved addition. Normalization/reordering is a stop/report.

Never use whole-firewall PUT, a second firewall, attach/detach, retag, import,
or rule deletion. Keep request/response evidence private. The repository has
no cloud write client for this operation; the owner executes it separately.
The external rule stays externally owned on teardown. See the
[DigitalOcean firewall API](https://docs.digitalocean.com/reference/api/reference/firewalls/)
and [backup policy response](https://docs.digitalocean.com/reference/api/reference/droplets/).
Weekly backups and their actual schedule are prerequisites, never reconciled.

## Approved owner installation

The installer requires Ubuntu 24.04, Python 3.12+, WireGuard kernel support and
compatible policy. Firewall inspection requires nft tooling and evidence that
nf_tables/nfnetlink are already loaded or built in. The read-only probe never
loads these modules and uses passive proc listener inventories. If prerequisites
are absent, the owner must separately approve and perform prerequisite tooling/
kernel setup, then obtain a fresh complete read-only preflight. Unknown firewall
state always blocks policy installation. `--install-packages` permits the fixed
wireguard-tools/nftables package command only when all other fresh checks pass;
it cannot bypass unavailable firewall inspection and never changes device packages.
Review the entire request and changes before authorizing it:

```sh
python3 "$WORKDIR/infra/digitalocean/host/prepare-install.py" --inputs "$INPUTS" --validation "$INPUTS_VALIDATION" \
  --report "${CURRENT_REPORT:?successful current preflight required}" --output "$INSTALL_REQUEST" --restrict-admin
```

The request contains public policy/key, fresh report checks and source/input/
target fingerprints. Add `--install-packages` only with package approval.
The installer verifies these, pins the public policy hash and rechecks host
identity/conditions inside the shared administration lock. Reports expire after
30 minutes. Store the request outside the asset directory so its bytes do not
change the source fingerprint. Obtain Matt's exact host-change approval through
the infra owner before transferring or running it.

Archive the reviewed commit's `infra/digitalocean/host/` assets and transfer
only that archive and the public request into protected owner staging. Do not
transfer cloud credentials, canonical state or the full local evidence folder.
Extract into a root-owned 0700 dedicated staging directory. With `$HOST_ASSETS`
and `$REMOTE_INSTALL_REQUEST` set privately on the host, the owner runs the
following command through the supported stock SSH caller (or supported inactive
interactive console) described below. Initial installation requires that
startup/caller provenance even when separate hardening is deferred:

```sh
sudo bash "$HOST_ASSETS/install.sh" "$REMOTE_INSTALL_REQUEST"
```

The installer creates a locked routine account when absent, removes only the
known per-user foundation full-sudo line with restriction approval, and blocks
any group membership beyond the routine private `latchlane-admin` group, or
unexpected sudo grants, for separate owner reconciliation. Shared accounts are untouched.
Its existing-host admin key uses root-owned `/etc/latchlane-ssh/authorized_keys`
(0644) in a root-owned traversable 0755 directory, with an admin-only SSH
Match drop-in. Privileged policy/config directories remain 0700. Account bootstrap validates and reloads
SSH without hardening owner/root authentication. The routine Match policy
requires public-key authentication, its single key file, no key lookup command
and no trusted user CA. Effective settings must verify these restrictions;
foreign rules that prevent them block and restore the attempted drop-in. The
conditional Include audit also rejects alternate routine credentials at
unsampled addresses; literal site-only User branches remain scoped to those
sites. It writes only latchlane assets, journals original file hashes and
ip_forward in
`/var/lib/latchlane/install-journal.json`, and changes ip_forward only if needed.
It never touches global nftables configuration or restarts Docker.
Repeated install compares bytes and protected pending activation records, and
checks the live dedicated table revision. Missing or changed owned policy is
reloaded through validation; inability to restore isolation stops wg0. A same-name
table without protected ownership blocks first installation. Systemd does not
detect arbitrary external table flushes. Successful unchanged reruns avoid reloads.

From a new restricted-admin SSH session run `sudo -n
/usr/local/sbin/latchlane-admin status`. Arbitrary sudo such as `sudo -n true`
must fail. Verify the separate owner still has full recovery sudo. Compare the
protected before/after snapshots and website/deployment health.

SSH hardening is a **separate gate**. After fresh non-root owner/admin key
logins and both non-root website deployment workflows are verified, record a
protected evidence JSON containing `timestamp`, `source_sha256`, `inputs_sha256`,
`target_sha256`, booleans `owner_nonroot_key_login`, `admin_fresh_key_login`,
`site_deployments:[true,true]`, and `match_contexts` for owner/admin/both deploy
identities. Each context must contain `user`, `host`, `addr`, `laddr`, and `lport`
from its approved full connection context; capture SSH_CONNECTION before sudo
drops it. Keep actual contexts in protected external evidence. Include `owner_user` and `site_users:["SITE_USER_A","SITE_USER_B"]`
using four distinct non-root identities including latchlane-admin. Timestamp
must be UTC ISO8601 with an explicit offset, generated with
`date -u +%Y-%m-%dT%H:%M:%S+00:00`. Each context supplies `user`, `host`, `addr`, `laddr`, and `lport` for effective
`sshd -T -C` checks. The installer also evaluates root under each address/host context.
Duplicates cannot substitute for required identities. Do not infer deployment success from authorized_keys or old logs.
Prepare a fresh request with `--hardening-evidence "$HARDENING_EVIDENCE"`, review
and separately authorize it. Evidence expires after 15 minutes. Hardening stages
`00-latchlane.conf`, validates syntax and effective Match policies, then reloads
SSH. Failure restores only that run's drop-in, never forces a restart. Keep the
original session open until second-session owner/admin/site checks pass. If
root/password access is still needed, leave hardening and acceptance pending.

## Restricted administration and recovery

The only routine sudo command is `/usr/local/sbin/latchlane-admin` with one exact
verb: `install`, `sync`, `start`, `stop`, `restart`, `enable`, `disable`, `status`,
`show`, or `nft`. No caller filenames or extra arguments are accepted. Config
install consumes bounded stdin, validates/rebuilds renderer grammar in an
isolated namespace and pins the first hub key. Rotation requires owner action.
`status` reports unit/interface/table state, membership fingerprints and rollout;
`show` exposes only handshake freshness and aggregate transfer counters.

Use the [canonical Update and revoke procedure](solo-quickstart.md#update-and-revoke)
for transfer, intent/durability recovery and stale active versus inactive unit
recovery. Preserve the desired revocations and protected journal; never restore
a profile containing a revoked peer. Every start, restart and enabled boot uses
a fixed root-owned systemd activation entry that holds the administration lock
through validation, persistence, wg-quick up and live membership verification.
The wrapper releases its lock before waiting on systemd. Routine sudo verbs
remain unchanged. Claim success only after confirmed live convergence. Delete stale transfer copies and confirm the current CLI revision
before each install. One rollout at a time; no automatic rollback or tombstones
prevent an authorized admin deliberately submitting an old valid config.

Rollback stops/disables wg0 first, then removes only owned config, dedicated
table and units. Keep revoked peers revoked. Do not uninstall shared packages,
reset shared forwarding, or change cloud objects/backups/tags/firewalls. Compare
journal original ip_forward with current Docker/other owners before any restore.
On partial failure preserve journal/evidence and owner recovery access. Global
firewall reloads can erase this table without systemd noticing: detect through
explicit table/traffic checks, and keep incompatible loaders blocked. Reboot and
actual Docker coexistence acceptance require a disposable VM before real hosts.

On policy load/reload failure, stop the owned WireGuard unit and prove wg0 is
absent before any owned-table removal. Missing ownership proof preserves the
table for separate owner inspection. Roll back by stopping wg0 first, inspecting
protected ownership and journal evidence, then removing only proven owned assets.

Both initial owner installation (`10-latchlane-admin.conf`) and separate SSH
hardening (`00-latchlane.conf`) require the Ubuntu stock `ssh.service` startup
recipe, explicitly empty `SSHD_OPTS` and no service overrides. Read-only preflight
rejects known unsupported recipes/options; it cannot prove a future installer's
ancestry. For an active service, the actual installer caller must descend from
the service listener. An inactive stock service permits a real interactive
console with no SSH daemon in its ancestry. After request and owner verification,
only this approved install path may create a missing root-owned, non-symlink
0755 `/run/sshd` under protected `/run`; unsafe existing storage blocks. It must
then pass actual SSH syntax validation before persistent publication. Remote
preflight remains strictly read-only; inspection never starts/restarts SSH. The
installer checks freshly before mutation under its lock and rechecks
before publication. Unsupported service overrides/options and alternate recovery
channels require owner reconciliation even when hardening is skipped. Keep
recovery channels available without assuming they qualify as installer callers.
Conditional authentication exceptions in config/includes leave hardening pending
for owner review. Plain effective `sshd -T` must disable root, password and
keyboard-interactive authentication using the verified startup options, in
addition to every recorded context and the conditional Include audit.

The protected install journal retains previous bytes and mode or confirmed
absence for only the two fixed SSH drop-ins, bound to target, path and intended
content hash.
An interrupted pending publication uses that preimage on failed validation or
reload. A completed attempt's historical preimage is never reused for a new
publication: the new attempt records the currently verified owned bytes and
mode. Rollback deletion must fsync its parent before validation/reload; failure
leaves recovery pending. Unknown old pending evidence requires owner recovery;
foreign edits and symlinks are not restored over. Keep this private journal
through the required
second-session owner/admin/site verification. Explicit owner cleanup may remove
SSH preimages afterward; there is no routine rollback verb or WireGuard
membership backup/rollback.
