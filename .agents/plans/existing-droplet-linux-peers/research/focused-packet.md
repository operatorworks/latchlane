Constructive focused follow-up on the revised plan. Return a concise coverage table and only remaining material findings (maximum 2500 words). This is the single bounded follow-up. Verify fixes for distinct owner access, genuinely read-only preflight and account sequencing, config replacement/durability uncertainty, repeated Peer grammar, staging ownership, local vs remote boundary, and durable/live status. Also map every user outcome to an acceptance criterion; report No material findings if corrections close the gaps. Do not edit files, implement, delegate, read other seat reports or recursively invoke any panel/skill. Use normal tools and actual checkout access. Always unset CLAUDE_CODE_OAUTH_TOKEN. Preserve privacy placeholders.

Selected design rationale: lookup-only cloud infrastructure, operator-owned firewall, explicit owner SSH installer and shared strict Python wrapper minimize state and bound routine administration.

# User request (verbatim except privacy substitutions)

Use the implementation-plan skill at $IMPLEMENTATION_PLAN_SKILL (read it and its references fully, and follow $TRUSTED_AGENTS_GUIDANCE). Plan name: existing-droplet-linux-peers. Write the plan under .agents/plans/existing-droplet-linux-peers/.

Repository: operatorworks/latchlane, this checkout, currently on feat/solo-foundation (PR #1, solo foundation, not yet merged). Create branch plan/existing-droplet-linux-peers from feat/solo-foundation (53ddce1).

Panel routing: the skill's Grok proposal/refinement seat is filled by agy (run agy --print ... with the same prompt the seat would get, from the repo root, normal tools), not the Grok CLI. Opus via claude, Sol via codex. Always unset CLAUDE_CODE_OAUTH_TOKEN. Never modify the skill's helper scripts. If agy fails twice, record that seat as pending and mark the plan Blocked rather than substituting.

Application context (standing defaults, already confirmed; do not ask): has_active_users=false, backward_compatibility_required=false, feature flags not applicable.

Goal: latchlane is to replace Tailscale for Matt, who is running out of Tailscale seats. The first user is his Steam Deck (SteamOS 3, Arch-based, read-only root by default, NetworkManager present), which must reach his DGX Spark (aarch64 Ubuntu 24.04, at home) from outside the home for game playtests, through a DigitalOcean WireGuard hub. Context and gap analysis: read $GAP_ANALYSIS and $LIVE_FOLLOWUPS.

Plan packages 1-3 from that analysis:

1. Existing-droplet hub mode in Terraform AND Pulumi Go, kept at parity (with parity tests):
   - Look up an existing droplet (data source) instead of creating one; keep region/size inputs for the new-droplet path.
   - The shared droplet already has a DigitalOcean cloud firewall (SSH limited to the owner's home IP, 443 open). Add UDP 51820 to THAT existing firewall; never create or attach a new firewall in this mode. UDP 51820 is already open there with no listener, so the firewall step must be a no-op when the rule already exists, and must not remove or reorder the firewall's other rules. Plan how Terraform/Pulumi can do this without taking ownership of or replacing the existing firewall (e.g. a firewall-rule resource or a documented operator step), and state the tradeoff.
   - Leave droplet backups exactly as they are: the shared droplet has weekly backups enabled and the current IaC sets backups=false on droplets it creates. Existing-droplet mode must not manage or change droplet attributes.
   - Install and configure the hub over SSH with an idempotent script instead of cloud-init. It must NOT flush nftables: create/replace only a dedicated table (e.g. table inet latchlane), never touch other tables or Docker's chains. Leave Caddy's ports alone: Caddy will later share the host and serve $SITE_A only to latchlane peers, so keep nftables changes scoped to latchlane's own table and wg0, and make sure the design can later allow wg0 -> Caddy on the host without opening Caddy publicly.
   - Preflight checks (read-only) before any change: existing ruleset summary, cloud firewalls on the droplet and whether UDP 51820 is present, listeners on UDP 51820, ip_forward, Docker presence, backups state, OS compatibility.
   - Coexistence with Docker and the websites ($SITE_A, $SITE_B) on the shared droplet.
   - Turning off root and password SSH login is acceptable: the $SITE_B deploys use a dedicated non-root key user; $SITE_A is still being checked, so make that a preflight/verification item.
   - Add an optional extra-tags input (follow-up 3), at parity. In existing-droplet mode, avoid retagging in ways that change which firewalls apply.
   - Any apply or droplet change needs the owner's OK; the plan describes steps but nothing is applied.

2. Restrict latchlane-admin sudo: today cloud-init grants latchlane-admin NOPASSWD:ALL. Keep the dedicated latchlane-admin user with our SSH key, no root login, and replace full sudo with a restricted sudoers rule or a small root-owned wrapper allowing only the WireGuard hub operations (install/sync wg0.conf, systemctl for wg-quick@wg0, wg show, reading the latchlane nftables table). Cover both new-droplet and existing-droplet paths, at parity.

3. Linux peer onboarding docs and a skill:
   - Spark as always-on home spoke using wg-quick@wg0 (wireguard-tools install on the Spark is waiting on Matt's approval; the kernel module is present). Outbound to the hub with PersistentKeepalive, no home port forwarding.
   - Steam Deck using NetworkManager: nmcli connection import type wireguard file <name>.conf, autoconnect off, no pacman installs, respecting the immutable root.
   - Key generation on the admin machine and delivery by file over scp (not QR) for Linux peers.
   - Verification checklist: handshake, overlay ping, MTU probe, latency.
   - Address range: set the overlay explicitly to 10.77.0.0/24 for this deployment (repo default is 10.231.77.0/24; 10.77.0.0/24 is accepted by current validation). LAN is 10.0.0.0/24; Tailscale/NetBird use 100.64/10.

Include live integration testing on the Spark (small calls, never print secrets), and note what must wait for approvals (Matt's OK via the infra owner for any apply, Matt's wireguard-tools install, access to the Steam Deck).

Privacy: do NOT put any IP addresses (other than the overlay ranges above and documentation ranges), hostnames, droplet names, droplet IDs or home-directory paths in any plan file or commit. Use placeholders.

Deliver: follow the skill through Ready or Blocked. Commit only .agents/plans/existing-droplet-linux-peers/ on branch plan/existing-droplet-linux-peers with author and committer Matt Spurlin <mattsp1290@gmail.com>. Do NOT push, do not open a PR, do not change GitHub, do not implement the plan, do not provision anything. Leave the worktree clean.
When finished write $PLAN_REPORT with the branch, commit SHA, plan status (Ready/Blocked), seat statuses, and a short summary; end it with the line PLAN-DONE. If you must stop, write PLAN-BLOCKED.md instead.

# Shared brief
Request: plan packages 1–3 for replacing personal Tailscale seats with a DigitalOcean WireGuard relay, first Linux peers a Steam Deck (SteamOS 3, immutable root, NetworkManager) and Spark (aarch64 Ubuntu 24.04). Repository operatorworks/latchlane; source 53ddce181280292d07c524d39cd70d0618d2cf99, unmerged foundation PR #1. Current branch plan/existing-droplet-linux-peers. Repository root is the process working directory. No AGENTS.md found in checkout or parent session directory. Starting tracked/untracked status clean; no dirty content inventory (empty SHA256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855).
Application context user confirmed: has_active_users=false; backward_compatibility_required=false; feature_flags=not-applicable.

Required outcomes and hard constraints:
1. Existing-droplet mode in Terraform AND Pulumi Go with parity tests. Data-source lookup only; never manage/change existing droplet attributes, backups (weekly currently), tags, firewall attachments. Preserve region/size and backups=false for newly created droplets. Optional extra-tags at parity: apply only to new droplets; reject nonempty in existing mode to avoid changing firewall selection.
2. Existing cloud firewall already has UDP 51820 open and no listener, SSH restricted to owner home egress, HTTPS public. Never create/attach/import a new or existing firewall into managed ownership in existing mode. Missing UDP rule may use documented approved operator additive rule step; present rule must be strict no-op, no removal/reordering of others. Explain ownership tradeoff.
3. Existing host installs via idempotent SSH script (separate explicit operator execution acceptable), not cloud-init. Preflight read-only before any mutation: ruleset summary, associated cloud firewalls including tag-selected and UDP coverage, UDP listeners, ip_forward, Docker/backend/chains, backups, OS, deploy SSH identities for both websites. Preserve Docker, websites, existing ports and tables. Only replace dedicated inet latchlane table, never flush ruleset or restart global nftables loader. wg0-scoped forward restrictions must leave unrelated forwarding alone; base-chain accepts cannot override other chains' drops. Future host Caddy on wg0 must be possible without public exposure; no Caddy deployment now.
4. Dedicated latchlane-admin with supplied SSH public key, locked password, root/password SSH login off, replace NOPASSWD:ALL in both paths. Root-owned wrapper or constrained sudo supports install/sync wg0.conf, fixed systemctl wg-quick@wg0 lifecycle, safe wg show and nft table read. Untrusted config must not permit wg-quick hooks, arbitrary files, commands or key disclosure. Bootstrap privilege is owner-only, distinct from routine admin. Verify existing site non-root key deployment before SSH hardening.
5. Linux docs and setup skill: admin generates keys, render then scp protected files (no QR). Spark wg-quick@wg0 always-on, install wireguard-tools only after Matt approval (module present), outbound keepalive 25, no home forwarding. Steam Deck nmcli connection import type wireguard file <name>.conf; autoconnect off; no pacman/no immutable root changes. Verification handshake, overlay ping, MTU and latency, live Spark small calls without secrets and future Deck outside home. Deployment explicitly 10.77.0.0/24, repo default 10.231.77.0/24 unchanged; LAN 10.0.0.0/24 and CGNAT 100.64/10 must coexist. No subnet/default routing, DNS or alternate UDP port work.
6. Any apply or droplet/host change waits for Matt via infra owner. Spark package install and Deck access are separate gates. Planning authorizes no provisioning, implementation, GitHub changes, push or PR. Foundation merge is a future integration gate, no merge now.
Privacy: every output uses placeholders for ALL real IPs except stated overlay/LAN/CGNAT and documentation ranges. No actual hostnames, droplet names/IDs, home-directory paths, secrets, private keys, credential values. Use $SPARK_SSH, $HUB_SSH, $DECK_SSH, $EXISTING_DROPLET_ID, $EXISTING_FIREWALL_ID, $STATE_DIR. Do not read other seats' reports. Do not edit checkout or implement. Never modify helper scripts. Always unset CLAUDE_CODE_OAUTH_TOKEN in any child invocation. Do not recursively run panel or delegate.

Verified repository map:
- internal/hubinputs/inputs.go:17 Inputs, :29 Defaults, :33 Decode strict public JSON, :78 Validate; currently no target/id/tags.
- internal/cli/infra.go:27 prepareFlags, :33 bind, :58 prepare writes public iac/inputs.tfvars.json. Overlay derived from state.
- infra/digitalocean/deploy.go:16 Deploy always size lookup, tag/key/firewall/droplet/optional alerts, Backups false.
- infra/digitalocean/bootstrap.go:19 Bootstrap embeds cloud-init.yaml.tmpl; template currently unrestricted sudo, global flush ruleset and forward policy drop.
- infra/digitalocean/terraform/{main.tf,variables.tf,outputs.tf,versions.tf}; Terraform 1.17.3, DO 2.109.0. Outputs five strings hub_public_ipv4,hub_endpoint,droplet_id,firewall_id,overlay_hub_address.
- infra/digitalocean/pulumi/main.go reads strict shared input via LATCHLANE_IAC_INPUTS and Deploy; SDK v4.
- infra/digitalocean/parity_test.go:21 plannedResource, :42 parityFields, :81 TestTerraformParity compares managed resource properties/outputs, currently ignores data reads. :225 checkDeclarations checks shared defaults/fixtures; :324 checkTerraformDependencies must adapt count addressing.
- infra/digitalocean/deploy_test.go:28 mocks.Call, :45 NewResource, :83 capture; shared testdata/input-cases.json and size-responses.json; terraform/tests/hub.tftest.hcl.
- internal/wgconfig/render.go Endpoint fixed IPv4:51820; Hub outputs private-key/address/listenport and /32 peers; Peer outputs overlay-only AllowedIPs and PersistentKeepalive 25. No MTU/DNS/hooks. Keep existing state/key model.
- internal/e2e/netns_test.go:33 TestNamespaceHandshake gated LATCHLANE_WG_INTEGRATION=1, root namespace traffic/revocation acceptance.
- docs/solo-quickstart.md, infra/digitalocean/README.md, .agents/skills/latchlane-setup/SKILL.md and references/{interview,digitalocean,phone-and-crew}.md.
- .github/workflows/ci.yml gofmt, vet, golangci-lint, go test -race ./...; bash infra/digitalocean/verify-offline.sh runs Go mocks, Terraform fmt/init/validate/test and gated actual parity.
External evidence: DigitalOcean API supports additive POST /v2/firewalls/{firewall_id}/rules (https://docs.digitalocean.com/reference/api/reference/firewalls/). Prefer documented operator step if no verified standalone provider rule resource. nftables manual explains accepts are local to one base chain and drops final (https://netfilter.org/projects/nftables/manpage.html). NetworkManager connection.autoconnect false requires manual activation (https://www.networkmanager.dev/docs/api/latest/nm-settings-nmcli.html). Deck persistence/version remains live acceptance gap. Prior local analyses read by caller; sensitive source locations omitted; summarized constraints above supersede earlier suggestion to attach another firewall.

# Revised plan snapshot

## 00-overview.md
# Existing droplet and Linux peers

Status: Draft — refinement pending. Implementation has not occurred. No resources, device configuration, GitHub objects or deployments changed.

## Application context

```json
{
  "application_context": {
    "has_active_users": false,
    "backward_compatibility_required": false,
    "feature_flags": "not-applicable",
    "confirmation_digest": "ab97941855f64e2f51bbf671853250f752d4376b04ac72747311c6d6bc41ffcc",
    "confirmed_at": "2026-12-14T12:32:00Z"
  }
}
```

These standing defaults were supplied with the request on this date; the timestamp is the planning session's recorded confirmation time. This is an infrastructure capability, privilege-boundary change and operational documentation change. It affects public IaC inputs, CLI preparation, both engines, host assets, tests and the setup skill. There is no application migration or feature flag. Protect the shared host's unrelated workloads regardless of the absence of latchlane users.

## Outcome and design

The first Steam Deck reaches the always-on Spark through a DigitalOcean hub for game playtests. Use `10.77.0.0/24` explicitly for this deployment; retain repository default `10.231.77.0/24`. LAN `10.0.0.0/24` and CGNAT `100.64/10` routes coexist. Peers initiate outbound with keepalive 25; no home forwarding, subnet routing, default route or DNS changes.

The selected design has two separate phases: Terraform or Pulumi discovers the existing droplet and returns outputs; the infra owner separately preflights and installs host assets over SSH after Matt's approval. Existing mode owns no cloud resources. Both host paths share a strict routine-admin wrapper and dedicated-table policy. [Decision and comparison](research/decision.md) explains the base and rejected alternatives.

Before: new-droplet cloud-init grants full sudo, flushes the host ruleset and uses an unscoped forwarding drop policy. After: new mode retains provisioning and cloud-init; existing mode only looks up a droplet, followed by an owner-run idempotent SSH install. Both install the same scoped policy and constrained wrapper. Admin-generated peer files travel by scp to systemd on Spark and NetworkManager on Deck.

## Success criteria

- Existing-mode evaluated parity proves one ID lookup, zero managed resources and identical five string outputs. Droplet attributes, weekly backups, tags and firewall selection remain unchanged.
- Existing firewall UDP 51820 coverage causes zero writes. Missing coverage stops for an approved additive operator step on the same firewall, preserving every other rule and its relative order.
- Repeated installation preserves unrelated nftables tables, Docker behavior, listeners, website health and deployment access. Forwarding allows only overlay wg0-to-wg0 traffic and leaves unrelated traffic alone.
- Both paths deny arbitrary sudo and hostile wg-quick configs while permitting durable install, sync, fixed service lifecycle and safe status/table reads.
- Spark and Deck complete handshake, overlay ping, routing, MTU and latency checks; small Spark calls succeed; Deck repeats outside home with autoconnect off.

## Constraints and gates

Use only placeholders for private identifiers, addresses and paths. Runtime evidence stays in owner-only external storage. No private keys or profile contents in prompts, logs or commits. The shared host's web services and Docker remain externally owned. No new firewall, attachment, import, retagging or existing-droplet attribute management is permitted.

Foundation source is `53ddce181280292d07c524d39cd70d0618d2cf99`, branch `feat/solo-foundation`, unmerged PR #1. Implement against this foundation; landing/integration with that PR is a future gate, not a planning action. No backward-compatibility framework is needed, but existing cloud state must never be switched between target modes: use separate deployments/stacks, and stop on any unexpected destroy/replace.

Operational gates do not prevent writing implementation: Matt via infra owner approves each exact apply and host change; Matt separately approves Spark package installation; Deck access is required before device acceptance. Live gates remain pending. If preflight finds incompatible host/Docker drop chains, stop rather than modifying them; choosing another host or relaxing that boundary is an owner/user decision outside this plan. Site deployment identity proof is required before SSH hardening.

Non-goals: Caddy deployment, website migration, custom ports, DNS, ACL product, direct peer mesh, Tailscale removal, phone acceptance and packages 4–6 of the gap analysis. Later Caddy may bind the hub overlay address and receive wg0 TCP 443; this plan adds no public Caddy allowance or listener.

## Document map

1. [01-cloud-contract.md](01-cloud-contract.md): shared inputs, cloud ownership, lookup and parity.
2. [02-host-and-admin.md](02-host-and-admin.md): preflight, SSH install, dedicated nftables and bounded sudo.
3. [03-linux-peers.md](03-linux-peers.md): file delivery, Spark, Deck and live checks.
4. [04-execution-handoff.md](04-execution-handoff.md): dependency order, verification, approvals and completion.

No cross-repository capability request is required. No unresolved product decision blocks coding; live coexistence and access are deployment gates. Panel completion remains a planning gate until refinement closes.

## 01-cloud-contract.md
# 1. Shared cloud contract and lookup-only mode

Prerequisite: foundation source retained; separate external state for each engine and target. This package changes `internal/hubinputs/inputs.go` (`Inputs`, `Defaults`, `Decode`, `Validate`), `internal/cli/infra.go` (`prepareFlags.bind`, `prepare`), `infra/digitalocean/deploy.go` (`Deploy`), and Terraform `variables.tf`, `main.tf`, `outputs.tf`.

## Proposed public contract

All fields below are new; existing fields retain meaning unless explicitly stated. The separate owner key closes the new-host recovery gap when routine admin loses full sudo.

| Field / flag | Type / default | Validation and meaning |
| --- | --- | --- |
| `target` / `--target` | string / `new` | Exactly `new` or `existing` |
| `existing_droplet_id` / `--existing-droplet-id` | string / empty | Existing only: canonical positive decimal, bounded to 32-bit positive integer; new requires empty |
| `owner_ssh_public_key` / `--owner-ssh-public-key-file` | string / empty | Required new only: canonical Ed25519 key distinct from routine admin key; existing requires empty |
| `extra_tags` / repeated `--extra-tag` | list(string) / `[]` | New only: at most 16 distinct strings, pattern `^[A-Za-z0-9][A-Za-z0-9:_-]{0,63}$`, cannot equal hub name; existing rejects nonempty |

Initialize the slice non-nil: preparation uses encoding/json v1 and Decode rejects explicit null. Strict unknown/null rejection remains. Keep routine SSH key/name/overlay validation common. On new hosts, cloud-init creates locked-password `latchlane-owner` with the distinct owner key and full owner sudo; root/password SSH remain disabled. Do not register an additional cloud SSH-key resource: inject the owner public key through cloud-init, validate parity, and keep its private key external. Existing hosts retain their established owner account and reject owner-key input rather than modifying it. Test owner login/repair and routine-admin sudo denial separately. Keep region, size and budget syntactic validation, but creation availability/price checks apply only to new mode; actual existing region/size never become desired state. Existing `admin_cidrs` remain validated for documented SSH review, without cloud writes. Existing mode rejects nonempty `alert_email`: do not create tag-selected alerts or silently ignore requests.

Terraform and Go implement identical defaults, types and cross-field errors. CLI writes all fields to the existing public JSON; state schema/key ownership does not change. Add new `internal/hubinputs/inputs_test.go` under existing parent. Extend `internal/cli/cli_test.go` for default/new/existing round trips and malformed combinations.

## State ownership and outputs

In `Deploy`, validate first, branch to an ID-only `do.LookupDroplet` before `Bootstrap`, `GetSizes` or registration. The pinned SDK's actual symbol is `LookupDroplet`, with `LookupDropletArgs.Id *int`; online generated examples may use different names. Reject lookup failures, mismatched IDs, inactive state and missing/nonunicast IPv4 without leaking provider diagnostics containing credentials. Terraform uses conditional `data.digitalocean_droplet.existing` by ID and equivalent postconditions.

Creation-only gates cover sizes, tag, SSH key registration, firewall, droplet and alerts. Add Terraform `count` to singleton creation resources and update references/dependencies; alert for_each is empty for existing. Render cloud-init only on the creation branch. Pulumi existing mode registers zero managed resources. No provisioners, remote-exec, command resource, droplet import, lifecycle ignore_changes or protection workaround.

| Output (all remain strings) | Existing source |
| --- | --- |
| `hub_public_ipv4` | lookup IPv4 |
| `hub_endpoint` | lookup IPv4 plus fixed UDP port 51820 |
| `droplet_id` | canonical lookup ID |
| `firewall_id` | empty string = no managed firewall; not absence of external firewalls |
| `overlay_hub_address` | overlay host 1 |

New mode retains current five outputs, region/size price guards, `backups=false`, image and other creation defaults. Add extra tags only to the new droplet's tag list. Firewall and alert selectors remain the dedicated hub tag alone. Document that extra tags can select external firewalls even on new hosts, so operators review effective selection. Existing mode never registers tags, changes attributes/backups, enables monitoring, attaches firewalls or mutates existing SSH key registration.

## Existing cloud firewall: operator-owned prerequisite

Do not add `existing_firewall_id` to IaC input: multiple direct/tag firewalls can apply, and none is managed. Preflight receives `$EXISTING_FIREWALL_ID` separately to identify the owner-approved target and verifies it applies. Enumerate all pages of cloud firewalls and match both droplet IDs and tag intersection. Covered means an inbound UDP rule on the intended applicable existing firewall has source-address coverage of all IPv4 (represented in public docs as `$ANY_IPV4_CIDR`) and port 51820, a containing range, or the API all-ports representation. Confirm the pinned API representation for all-ports with fixtures. Narrow home-only, droplet/tag/load-balancer-only sources do not satisfy roaming-peer coverage. Inspect the effective union as context but do not mistake another firewall for the named intended firewall. Summarize effective SSH/HTTPS rules privately. Incomplete enumeration, unknown rule semantics or permissions fail closed.

If the intended existing firewall already allows required UDP 51820 ingress, perform no write of any kind. This deployment is expected to take that path. If missing, stop; after approval the infra owner uses DigitalOcean's additive `POST /v2/firewalls/{firewall_id}/rules` for only that ingress rule. Re-read immediately before writing and skip if another writer added it. Re-read afterward: the original ordered rule sequence and all original rules must remain, with only the authorized addition. Never use whole-firewall PUT/replacement, create/attach a second firewall, detach, retag, import or remove existing rules. If the API normalizes/reorders existing rules, stop and report instead of accepting a no-reorder claim. Record response/evidence outside Git.

Tradeoff: IaC cannot reconcile firewall drift or delete this externally owned rule on destroy. Re-run preflight before installs/changes. The pinned providers expose whole-firewall resources; a documented additive operator step avoids taking ownership even if a future rule-only resource appears. [DigitalOcean additive API](https://docs.digitalocean.com/reference/api/reference/firewalls/) documents the endpoint; [droplet lookup](https://docs.digitalocean.com/reference/terraform/reference/data-sources/droplet/) documents ID discovery. Verify pinned provider schema during implementation rather than silently upgrading it.

## Behavioral tests and parity

Extend shared `testdata/input-cases.json`, add new `testdata/droplet-responses.json`, and modify `deploy_test.go`, `parity_test.go`, `terraform/tests/hub.tftest.hcl`. Preserve existing fixture/default declaration coverage. Require Terraform droplet mock/override expressions to read the shared response fixture, not copy literals; extend declaration/binding checks to enforce that relationship. Permit `count` in the dependency checker while retaining attribute coverage. Indexed references retain resource root/member at ref[0:2]; verify this with a fixture instead of unnecessarily replacing the traversal parser. Record mock invoke tokens/arguments/results. Extend Terraform evaluated plan extraction and configuration checks for data-source reads: current `TestTerraformParity` skips data and `checkTerraformDependencies` must accept count/indexed references.

Prove equivalent lookup ID/results, all outputs, exactly one droplet lookup, no size lookup and zero managed resources for existing mode. Data reads may resolve into planned/prior-state values rather than resource_changes; inspect Terraform 1.17.3 JSON in a credential-free disposable fixture, then pin the parser to the observed shape with explicit absence failures. Do not treat two empty managed sets as sufficient parity.

Cover backups enabled and weekly policy in protected preflight, unrelated tags, nondefault existing region/size, lookup error/inactive/missing IPv4/ID mismatch, forbidden existing tags/alerts, new with existing ID, unknown fields/nulls, extra-tags normalization/defaults, and new price/size failure before registration. New-mode cloud-init asset bytes and managed properties stay at parity. Run `bash infra/digitalocean/verify-offline.sh` with the pinned toolchain; no credentialed apply is needed. Existing/new mode switching is an operator gate, not a promised engine validation failure: before approval inspect Terraform saved-plan JSON resource actions and Pulumi preview JSON operations; abort on any delete/replace or target/state mismatch. Test the inspection procedure with synthetic plans; do not claim cross-variable validation protects existing state.

## 02-host-and-admin.md
# 2. Shared host policy and restricted administration

Prerequisites: package 1 contract fixed; all host mutations remain approval-gated. Existing `Bootstrap` embeds `cloud-init.yaml.tmpl`; current template flushes the ruleset and grants full sudo. Replace that behavior for both paths with shared assets under new `infra/digitalocean/host/`, embedded by Go and read by Terraform. Existing hosts receive an explicit SSH installer, never cloud-init or an IaC remote-exec resource.

## Proposed files and ownership

| New file under `infra/digitalocean/host/` | Responsibility |
| --- | --- |
| `preflight.py` | local orchestrator, GET-only cloud inspection and read-only SSH probes |
| `install.sh` | owner-run idempotent host installation, no config secrets embedded |
| `latchlane-admin.py` | root-owned isolated-Python routine-admin wrapper |
| `latchlane.nft.tmpl` | dedicated table policy |
| `latchlane-nft.service` | dedicated table load/reload, with wg0 ordering drop-in |
| `sudoers-latchlane-admin` | exact wrapper verbs; no wildcard commands |
| `tests/` | Python unit/contract tests and explicitly gated VM tests |

Use root-owned `/etc/latchlane/hub.json` for pinned overlay, interface and port policy. Root owns wrapper, Python module parents, policy, sudoers, units, privileged scratch directories and `/etc/wireguard` (0700); configs 0600. Admin-owned 0700 transfer staging is separate and receives scp files at 0600; the wrapper consumes bounded stdin and never opens its filenames. Invoke `/usr/bin/python3 -I` through a fixed root-owned executable entry point, fixed environment and absolute subprocess paths. Use only standard-library parsing, no dynamic imports from writable paths. Ubuntu 24.04/Python availability is an explicit prerequisite/install check for new and existing hosts. Avoid shipping a general remote administration framework.

## Read-only preflight before any mutation

Proposed interface from repository root:

```sh
python3 infra/digitalocean/host/preflight.py --hub-ssh "$OWNER_HUB_SSH"   --droplet-id "$EXISTING_DROPLET_ID" --firewall-id "$EXISTING_FIREWALL_ID"   --inputs "$STATE_DIR/iac/inputs.tfvars.json" --evidence-dir "$EVIDENCE_DIR" --summary-only
```

`PreflightReport` (new conceptual type) contains schema version, source/input/target fingerprint, timestamp, pass/block checks and protected evidence references. Save full evidence only in an owner-only external directory. Public output uses counts, booleans and placeholders. Do not log SSH/API arguments with real identifiers, config contents or keys. Cloud probe supports GET only, preferably with owner-supplied scoped read-only credentials; a separate update credential is used solely for an approved additive operator step. Never broaden scopes automatically. SSH probe executes a fixed read-only command set. Inspect `/proc/modules` and `/proc/net/ip_tables_names` first; inspect already-present legacy tables only, never invoke tools that instantiate absent tables. Use `modinfo`/sysfs, never `modprobe`. Verify module/table inventories unchanged in a disposable VM. Keep cloud credentials and canonical state entirely on the admin machine. Missing privilege/access is an unknown/block result, not a pass. Recheck mutable prerequisites just before owner install.

Required checks: Ubuntu 24.04 compatibility and architecture; WireGuard kernel/tools/Python/nft availability; existing wg0 ownership; UDP 51820 listener free for initial install (on rerun permit only verified latchlane wg0); ip_forward and sysctl source; rp_filter; route overlaps; nftables table/chain/hook/priority/policy summary; iptables legacy/nft backend, UFW/firewalld and global loader behavior; Docker presence/backend/containers/networks/forward policy; TCP listener bind scopes, Docker DNAT/published port mappings on TCP 80/443, both websites' health and peer wildcard/overlay listener inventory; all associated direct/tag cloud firewalls and UDP coverage; all droplet attributes, backups enabled and actual weekly policy/schedule. No changes to backups, monitoring or tags. Take before snapshots of foreign policy and services; normalize volatile counters/handles/timestamps when comparing to avoid false drift from normal traffic.

Read-only inspection records existing owner recovery access/non-root key login and available non-root deployment evidence. Absence of latchlane-admin on first install is expected, not a preflight failure. Fresh latchlane-admin login belongs after approved account/bootstrap creation. The separate SSH-hardening gate requires that fresh login and both website deployment workflows using non-root keys. One site's workflow is known to use a dedicated non-root identity; the other's remains unverified. If existing evidence is insufficient, record a pending hardening gate; any current-revision test deploy occurs as a separately approved mutating verification step after read-only preflight, never within it. Mere presence of authorized_keys or old log entries is insufficient. Identify sudo/group/authorized_keys/sshd Match grants. Do not proceed if root/password access is still required.

## Dedicated nftables policy

Create/replace only `table inet latchlane` in one checked transaction, compatible with the installed nft version on first install and rerun. Use table-create-if-absent then delete/recreate within the same transaction if needed; test no missing-table failure and no unfiltered interval. Never `flush ruleset`, write `/etc/nftables.conf`, restart its global loader, restart Docker, edit Docker chains, or modify other tables. Keep the dedicated rules file outside global includes to avoid double loading.

Input and forward base-chain policies are accept. All restrictive verdicts are scoped to wg0. Input: explicitly drop TCP 22 on wg0 before any established allowance; accept overlay-source traffic to hub overlay address, then drop other wg0 input including IPv6. Non-wg0 input returns unchanged. Forward: allow wg0→wg0 only for IPv4 source/destination in overlay, then drop every other forward path involving wg0 (including wg0→public/VPC/Docker and reverse). Non-wg0 forwarding returns unchanged. No NAT or default route changes. Peer /32 AllowedIPs enforce peer source identity. Both policy variants share exact assets.

A dedicated oneshot service validates/loads only this table. A wg-quick@wg0 drop-in requires successful policy load before tunnel start; stopping policy must stop the tunnel before deleting the table. Guard service/reload failure so wg0 cannot stay active after latchlane policy disappears. Global firewall reload may erase a table without systemd detecting it: preflight blocks a known incompatible global loader; document detection through table/traffic verification, not a false claim that dependency ordering detects arbitrary nft flushes. Reboot/reload acceptance must demonstrate persistence with the actual approved loader configuration, without changing foreign tables.

[nftables verdict semantics](https://netfilter.org/projects/nftables/manpage.html): accept in this table cannot override another chain's drop. If Docker or host firewall blocks UDP ingress, wg0 input or relay forwarding, report a deployment blocker. No DOCKER-USER rule, Docker daemon flag or UFW rewrite is authorized here. Owner must select a compatible host or obtain a separate scope decision. Priority changes cannot bypass the conflict.

Future Caddy: allow wg0-to-hub traffic without adding a public-interface accept. Future work must bind an appropriate overlay listener and preserve existing public website listeners; nftables cannot distinguish HTTPS virtual hosts. This package installs no listener and changes no TCP 80/443 policy. Wildcard Docker DNAT can intercept the overlay address before host Caddy; preflight records this explicitly. Future website work must choose a non-conflicting overlay port or separately approved binding/NAT change, without touching Docker chains in this package.

## Privilege boundary and config lifecycle

Create dedicated locked `latchlane-admin` with supplied public key. It must not belong to sudo/admin/Docker groups or inherit unrestricted grants. Remove the known NOPASSWD:ALL grant from the new cloud-init and owner-approved existing account configuration, and verify effective `sudo -l`; unexpected grants stop installation for reconciliation. Do not modify unrelated accounts. New-host cloud-init explicitly creates the distinct `latchlane-owner` account/key with full owner privileges; existing hosts use their pre-existing owner. Document `$OWNER_HUB_SSH` for owner operations and `$HUB_SSH` for restricted latchlane-admin. Verify owner repair after hardening using the separate identity; do not rely solely on an unspecified console.

Proposed fixed wrapper verbs: `install`, `sync`, `start`, `stop`, `restart`, `enable`, `disable`, `status`, `show`, `nft`. Sudoers permits each exact verb only via root-owned executable; no arbitrary args/unit/interface/path, shell, editor, install, journalctl, nft mutation or generic wg/systemctl access. `show` uses fixed wg0 handshakes/transfer/listen-port queries with sanitized summary; no endpoints, private/preshared keys, dump or showconf. `nft` lists only inet latchlane. Exit nonzero with safe reason codes and no candidate line contents. Fixed status fields distinguish service enabled/active state, actual wg0 presence, table presence, desired/live public-membership fingerprints, and rollout state; an active oneshot systemd unit alone is not tunnel health. Compare membership internally without exposing profile bytes, endpoints or keys.

`install` accepts at most 64 KiB of candidate bytes from stdin (file arrives via protected scp staging). `HubConfig`/`PeerConfig` (new conceptual types) parse then regenerate the exact allowed grammar from `internal/wgconfig.Hub`: one interface, fixed pinned address/prefix and ListenPort 51820, valid base64 private key, unique public keys and distinct overlay spoke /32s excluding hub/network/broadcast. Require exactly one `[Interface]` and zero or more `[Peer]` sections. Repeated Peer sections are valid; reject repeated Interface sections, duplicate fields within a section, unknown sections/keys, comments carrying directives, NUL/control characters, hooks, DNS, SaveConfig, Table, MTU, Endpoint, arbitrary paths and extra route prefixes. Reject duplicate hub/peer identity. Pin hub key identity on first successful install; rotation needs owner action. Never source/eval raw input or run wg-quick on unvalidated content. Use argv subprocesses without shell and a root-owned lock. Validate kernel config on a temporary WireGuard interface in an isolated namespace, clean it on every path and suppress key-bearing diagnostics.

Write canonical durable wg0.conf by atomic same-filesystem replace with file+directory fsync. If active, sync live peers toward that durable revision; if inactive, do not auto-start. `sync` applies only that durable file. Fixed systemctl verbs operate only wg-quick@wg0; status is restricted fields. Never accept a caller filename or write through writable symlinks. Safely generate stripped native config from parsed values rather than executing arbitrary wg-quick hooks.

No routine rollback-to-previous-config verb: it could restore revoked peers. After durable install succeeds but sync fails, return `rollout_pending`; retain desired file, retry sync via SSH, and fail closed by stopping wg0 if a removed peer remains authorized. Revocation completes only when durable and live membership exclude the peer and restart preserves removal. Lifecycle states are `rejected_before_replace` (old config unchanged), `replaced_durability_uncertain` (new file visible but file/directory persistence failed or interruption occurred), `durable`, and `rollout_pending`/`applied`. After replacement retain the desired candidate, report uncertainty and recover/fsync/reconcile before claiming success; never restore a removed peer. File fsync failure before replace leaves old content; directory fsync failure after rename cannot promise that. Stop wg0 whenever revocation isolation is uncertain, and test injected interruption/fsync errors on both sides of replacement. Serialize concurrent attempts; define stale candidate operator sequencing using current CLI revision, without adding a new distributed revision protocol. This prevents automatic rollback re-admission, not an authorized administrator deliberately submitting a valid older desired membership. Require fresh render/revision confirmation and deletion of stale transfer copies before each install. Do not add a tombstone registry: admin already has authority to enroll fresh keys, and preventing arbitrary future membership changes is outside the existing authority model.

## Owner installer and shared cloud-init

The local operator first runs cloud/SSH preflight, reviews current evidence and obtains the exact change approval. It copies reviewed public assets over SSH and runs remote `install.sh` as the established owner; no cloud token, canonical state or local evidence directory travels to the host. The remote installer receives source/input/target fingerprints and public policy/key, verifies target identity and rechecks mutable host conditions immediately before mutation. It rejects mismatch/stale inputs or failed checks, compares content before atomic writes, creates only missing packages/account, reconciles latchlane-owned files and validates nft/sudoers/sshd before activation. Repeated execution creates no duplicate users/rules or unnecessary service reloads. Record a protected journal of owned files and original sysctl value for partial recovery. Enable ip_forward only via dedicated sysctl after approval; preserve existing value if already 1. Do not change Spark forwarding.

Harden SSH last: stage `00-latchlane.conf`, run `sshd -t` and effective `sshd -T` including relevant Match contexts, then reload ssh (no forced restart fallback). Keep original session open until second-session owner/admin/site deploy checks pass. Failure restores only that run's latchlane SSH drop-in via existing recovery channel. Do not claim cloud-init reruns migrate a deployed foundation host; it needs the same separately approved installer.

Change `bootstrap.go`, `cloud-init.yaml.tmpl` and Terraform rendering to inject identical shared wrapper/nft/service/sudoers bytes. Cloud-init retains new-host package setup but removes full sudo/global loader policy. No secret hub config in user_data. Test YAML/indentation and byte equality across engines. Assert rendered UTF-8 user_data stays below 60 KiB (headroom under the [64 KiB API limit](https://docs.digitalocean.com/products/droplets/reference/api/droplets/)); fail instead of truncating or downloading unaudited assets. Existing mode returns no cloud-init and runs install.sh solely through owner SSH after approval.

Rollback: stop/disable wg0 before removing owned config/table/unit; never restore revoked access. Remove only latchlane-owned files/rules. Do not uninstall shared packages or reset ip_forward if Docker/another service now needs it. Reconcile observed original setting and current owners before restoring. Cloud resources/backups/tags/firewall remain untouched; operator-created UDP rule stays owner-managed.

## Tests and acceptance

Unit tests under proposed host/tests prove grammar acceptance for actual renderer output with zero/one/multiple peers, malicious hook/path/env/symlink/config rejection, bounds, fixed verbs and safe diagnostics. Inject failures before/after durable replace, sync, policy load, sudoers validation and SSH reload. Disposable VM tests prove effective sudo denial of arbitrary commands, no writable privileged parent, full installer rerun idempotency and recovery.

Adapt `internal/e2e/netns_test.go` to consume the new dedicated policy location. Add proposed `TestHostPolicyCoexistence`: sentinel foreign tables survive repeated loads, unrelated forwarding works, wg0→wg0 succeeds, public/VPC/Docker forwarding and wg0 SSH fail, conflicting foreign drop is detected, IPv6 cannot escape. Exercise actual Docker nft/legacy backend in an approved disposable VM; a simulated drop-chain test alone does not prove live Docker compatibility. Fail explicit integration runs on missing capabilities rather than counting skips. See handoff commands.

## 03-linux-peers.md
# 3. Linux peer onboarding and setup skill

Prerequisites: cloud/host packages verified offline; hub deployment approval and live coexistence checks passed. Add new `docs/linux-peers.md` and `docs/existing-droplet-hub.md`; modify existing `docs/solo-quickstart.md`, `infra/digitalocean/README.md`, `.agents/skills/latchlane-setup/SKILL.md` and references `interview.md`, `digitalocean.md`; add new skill `references/linux-peers.md`. Route Linux choices to this file flow instead of phone QR/Crew. Replace all full-sudo examples and the `sudo -n true` expectation with wrapper operations. Clarify phone QR output is a new .png under state, preserving the existing phone flow separately.

## Admin-generated keys and delivery

Use external encrypted owner-only `$STATE_DIR`. Explicitly initialize `--overlay-cidr 10.77.0.0/24`; do not change repository default `10.231.77.0/24` or reserve a different range. Check local routes, hub VPC, Docker networks, LAN `10.0.0.0/24`, CGNAT `100.64/10` and concurrent VPNs on all devices before init. Keep Tailscale available until separate cutover approval. Use stable owner-approved SSH egress, not broad rotating-CIDR workarounds.

Use existing `peer add` and `render hub` / `render peer` commands; keep all key generation on the admin machine. Endpoint comes privately from IaC output and stays on UDP 51820. Peer AllowedIPs remain overlay-only, hub AllowedIPs /32 per peer, PersistentKeepalive 25. Record assigned addresses from `peer list`, never assume allocation order. Do not add route exports, home port forwarding, DNS, alternate endpoints or peer-side key generation.

Create destination 0700 staging directory over verified SSH, scp with mode preservation from a 0600 source, verify permissions before use and remove transfer copies after successful installation. Treat filenames/paths as private parameters. Hub admin stages file by scp then feeds it to fixed wrapper `install` stdin; no caller-selected privileged path. Canonical state and rendered profiles remain protected for future management; do not delete them with transfer copies. Never cat configurations or put keys/profile bytes into agent context, command arguments or diagnostics. QR is for phones only.

## Spark: always-on spoke

Supplied evidence says Ubuntu 24.04/aarch64, kernel module present, tools absent, existing forwarding enabled and Tailscale running. Revalidate using small read-only calls. A planning-session SSH probe could not resolve the configured alias; no live host facts were reconfirmed and no changes occurred.

Matt's wireguard-tools approval is mandatory before `apt-get install --no-install-recommends wireguard-tools`. A separate host-change approval covers profile installation and service activation. Use existing owner sudo, not the hub wrapper. Install root-owned `/etc/wireguard/wg0.conf` 0600 under 0700 directory, remove staged copy, then enable/start `wg-quick@wg0`. Refuse if wg0 is already owned by another connection. Do not set ip_forward=0 or alter its current value: being a spoke does not justify breaking existing workloads. No home port forwarding/firewall change. Before activation inventory wildcard/overlay listeners and have Matt accept which existing services all enrolled peers may reach; no ACL feature is added here. Verify service active/enabled and restart persistence in an approved window; keepalive provides outbound NAT mapping.

## Steam Deck: NetworkManager

Access is pending. Inventory wildcard/overlay listeners and obtain exposure acceptance before activation. Verify actual SteamOS/NM version, kernel capability, supported WireGuard import, Desktop Mode/polkit authority, available interface name and persistent profile storage. Use a profile basename of at most 15 characters and select its resulting UUID without printing secrets. Require an approved local admin/polkit action if needed; do not assume passwordless authorization.

Document the required command `nmcli connection import type wireguard file "$DECK_PROFILE"`, then immediately `nmcli connection modify uuid "$DECK_UUID" connection.autoconnect no`, `nmcli connection down uuid "$DECK_UUID"` if activated, and verify autoconnect=no before manual up. Import can default autoconnect on; do not claim it stays down automatically during import. Run this local Desktop Mode sequence with the hub peer not yet admitted/activated, so no traffic can flow before the profile has been disabled; if config was already admitted, remove/withhold admission for import under the current deployment approval. For first enrollment: add Spark, render/install its hub membership, then add Deck and render only its peer file; withhold the next hub render/install until Deck autoconnect is verified off. Complete hub sync only after verification. On import/modify failure, remove only the newly imported profile and stop. Never disable global networking or delete unrelated profiles to solve this.

Use `nmcli connection up/down uuid "$DECK_UUID"` for playtests. No pacman installs, steamos-readonly changes or wg-quick service on Deck. NetworkManager writes its own protected profile using its normal privileges; immutable root remains enabled. Verify no default route/DNS changes, overlay route and keepalive, autoconnect off after reboot, and profile persistence after SteamOS update when accessible. [NM import contract](https://networkmanager.dev/docs/api/latest/nmcli.html) and [autoconnect property](https://www.networkmanager.dev/docs/api/latest/nm-settings-nmcli.html) guide commands; actual Deck behavior is a live gate, not a proven persistence guarantee.

## Verification and small live calls

Owner-only evidence records date, source/input hashes, device/platform versions, checks, status and timing; summaries redact identifiers and never include profiles/private keys. Suggested commands are procedures for later approval-gated execution, not already-passed tests.

1. Generate overlay traffic; check hub wrapper `show` for fresh nonzero handshake age (within 120 seconds after traffic) and counters. On Spark use a fixed `wg show wg0 latest-handshakes` query with output reduced to age/pass, never showconf/dump. On Deck check NM active state; if wg is absent, use hub-side handshake evidence rather than installing it.
2. `ping -q -c 20 -W 2 10.77.0.1` from Spark and Deck; peer-to-peer ping the address privately recorded from peer list. Confirm overlay route, unchanged default/LAN/CGNAT routes and DNS, and public internet continuity. Test TCP 22 to hub over wg0 is blocked and ordinary owner SSH still works.
3. Read actual interface MTU. Probe `ping -M do -c 3 -W 2 -s 1200 "$PEER_OVERLAY"`, then payload MTU minus 28 (1392 only if MTU 1420); reduce bounded sizes to identify a working payload. Record largest successful payload and loss; a larger-probe failure alone does not prove ideal MTU. If PMTU fails, owner reviews a peer-specific MTU adjustment and retests; do not redesign default renderer here.
4. Record ping loss/min/avg/max and hub detour latency before game playtest. Matt judges usability against a privately recorded playtest target; do not invent a latency SLO. Record shared hub CPU/container/web health during the short test.
5. Make two small Spark application calls from an enrolled overlay source, then repeat from Deck outside home when available. The operator supplies a known safe health/test route and synthetic request with no model/workload assumptions. Use protected `$STATE_DIR/spark-small-call.curl` with explicit overlay destination, `noproxy=*`, bounded response size and connect timeout; confirm route uses tunnel. Example:

   ```sh
   curl --disable --config "$STATE_DIR/spark-small-call.curl" --fail --silent      --output /dev/null --max-time 30 --max-filesize 65536      --write-out '%{http_code} %{time_total}\n'
   ```

   Report status and timing only. Stop on failure or unexpected work; no benchmarks, secret-bearing payloads or public endpoint substitute. Owner identifies the small-call interface before live acceptance, not before code can be written.
6. Deck outside-home test repeats handshake, peer ping, MTU, latency and small calls. Broadcast/multicast discovery does not traverse this overlay; connect by assigned overlay address. Networks blocking UDP 51820 are a documented limitation; alternate ports remain deferred.
7. Remove a disposable test peer, sync, confirm absent from durable/live hub membership, restart and verify access remains denied. Disconnect Deck and confirm autoconnect remains off. Tailscale seat removal is a later owner action.

Each live check is pending until its own approval/access gate is satisfied. Evidence of mocks, local namespaces or a hub-to-Spark call cannot substitute for the actual Deck outside-home path.

## 04-execution-handoff.md
# 4. Execution handoff

This plan authorizes no implementation or apply. When implementation is authorized, use `$implementation-plan` numbered work files as the contract for `$plan-pr-loop`. Keep foundation integration explicit; no current GitHub changes.

## Work order

| Package | Change surface | Depends on | Completion evidence |
| --- | --- | --- | --- |
| A: public contract | 01: Inputs/Defaults/Validate/Decode, CLI flags and fixtures | foundation source | strict round-trip and cross-field cases |
| B: IaC parity | 01: Deploy, Terraform inputs/resources/data/outputs, mocks/parity tests | A | evaluated lookup/resource/output parity, zero managed resources existing |
| C: policy/admin assets | 02: new host assets, Bootstrap/cloud-init and Terraform asset rendering | A | strict parser/privilege tests, byte-identical assets, scoped table tests |
| D: preflight/install | 02: preflight.py/install.sh, protected evidence schema | B, C contracts | GET-only preflight, repeat install/partial-failure VM evidence |
| E: docs/skill | 03: runbooks and setup references | B–D commands fixed | placeholder-only command walkthrough and platform branches |
| F: offline integration | tests/CI plus all work files | B–E | full gates below; no credentialed provisioning |
| G: operational acceptance | 03 live checklist, cloud/host before-after checks | F and all approvals | real host/Spark/Deck evidence, pending until executed |

Request an earliest possible small read-only host compatibility probe from the infra owner, focusing on public UDP ingress and forwarding-chain drops; this can reject an unsuitable deployment before expensive live work. If access is unavailable, continue independent offline implementation and keep deployment blocked. B and C can proceed independently after A, but their shared cloud-init/parity edits need one integration owner. E can draft independently; finalize after commands stabilize. Do not run simultaneous applies or concurrent config/revocation rollouts. Use one engine per hub and separate external state per target; flipping new to existing in an existing stack risks destroy and must stop.

## Exact offline gates

Run from repository root with pinned Go 1.27.3, Terraform 1.17.3, provider lock and existing lint version. Helpers used for this planning workflow remain unchanged. New host tests join CI directly alongside Go and Terraform parity.

```sh
unset CLAUDE_CODE_OAUTH_TOKEN
test -z "$(gofmt -l cmd internal infra)"
go vet ./...
golangci-lint run ./...
go test -race ./...
bash infra/digitalocean/verify-offline.sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s infra/digitalocean/host/tests -p 'test_*.py'
bash -n infra/digitalocean/host/install.sh
git diff --check
```

The Python/host commands name proposed files. Do not rewrite skill helpers or weaken existing parity. Terraform is unavailable in the planning environment; implementation must provide evaluated Terraform evidence, not treat this limitation as parity success.

In an approved disposable privileged Linux VM:

```sh
LATCHLANE_WG_INTEGRATION=1 go test -count=1 -v ./internal/e2e -run '^(TestNamespaceHandshake|TestHostPolicyCoexistence)$'
LATCHLANE_HOST_INTEGRATION=1 PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s infra/digitalocean/host/tests -p 'test_host_integration.py'
```

The second test suite/name is proposed. Explicit integration requests must fail if privileges/tooling are unavailable; skipped tests cannot pass the acceptance gate. Do not run privileged installer tests on the developer workstation or live shared droplet. Include actual Docker backend coexistence, unrelated sentinel tables/forwarding, SSH service reload/second-session login, sudo negative cases, reboot policy ordering, idempotency and recovery injections. Include a first-install host without admin, owner repair after hardening, repeated Peer sections, active service with missing wg0, and file/directory fsync failures. Fixed read-only probes must leave loaded module and table inventories unchanged.

## Approval and integration gates

| Gate | Owner | Required before proceeding |
| --- | --- | --- |
| Foundation landing | repository owner | approved integration with unmerged PR #1 before final downstream landing |
| Existing host read-only evidence | infra owner | current all-firewall enumeration, backups schedule, OS/listeners/forwarding/Docker/site/deploy checks |
| Any IaC apply including lookup-only output recording | Matt via infra owner | exact source/input/plan hash, account/backend/target-state match, saved-plan/preview actions inspected for delete/replace and abort on any unexpected action, explicit OK |
| Firewall addition if absent | Matt via infra owner | identified existing applicable firewall, fresh missing-rule result, only approved additive rule; current expected no-op |
| Host install/hardening/config/service changes | Matt via infra owner | reviewed changes, recovery access, non-root site deploy proof, no foreign-chain conflict |
| Spark tools install and activation | Matt | package install approval and exact subsequent device-change approval |
| Deck access/import/manual activation | Matt | device access, local authority and import-admission sequencing |
| Live app/outside-home acceptance | Matt/operator | safe small-call route/input, bounded tests, real Deck external network |

No need to request these approvals during planning. If any live gate fails, record owner and evidence, leave deployment/acceptance pending and preserve existing services. Approval is never inferred from elapsed time.

Compare protected before/after snapshots: all droplet fields/backups schedule/tags/firewall associations unchanged; cloud rules unchanged in expected no-op; foreign nft/iptables structural policy unchanged; Docker/container networking, website HTTP(S) health and deployment key workflow work; ports unchanged except intended WG UDP listener; root/password login disabled only after gate; arbitrary admin sudo fails. Recheck after reboot/reload in approved window. Detect foreign policy drift separately from latchlane-owned changes.

## Definition of done and recovery

Code completion requires all offline and disposable-host gates with assertions proving requirements, docs/skill consistent with commands and a review of privilege failure modes. Operational completion additionally requires approved shared-host acceptance, Spark service persistence, two small calls and actual outside-home Deck test with autoconnect off. Do not describe either stage as completed by this plan.

On partial IaC failure retain external state and reconcile with same engine; never destroy shared resources to recover. On installer failure preserve evidence and owned-file journal, stop wg0 if isolation is uncertain, and rerun or roll back only owned files. Config sync retries toward durable desired membership; never restore revoked peer access. Keep owner SSH/console and Tailscale as recovery routes. Do not change unrelated host settings during rollback.

Deferred: Caddy/website migration and overlay-only virtual-host exposure, ACLs, naming/DNS, alternate UDP port, direct mesh, state/key architecture changes, Tailscale seat removal, generic config-management platform. No external request blocks implementation. Actual host conflict, absent approvals, Spark tools and Deck access block their corresponding live steps.
