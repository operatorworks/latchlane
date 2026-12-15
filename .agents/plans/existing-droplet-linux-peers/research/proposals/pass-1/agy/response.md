# Implementation Proposal: Existing-Droplet Mode, Hardened Host Bootstrap, and First Linux Peers (Packages 1–3)

*Note on repository references: all paths below are repository-relative (no local home-directory paths emitted). Unverified claims are explicitly labeled `[UNVERIFIED]`.*

---

## 1. Central Idea

Extend Latchlane along a single strict boundary: **read-only cloud discovery in IaC, isolated single-table host policy with least-privilege runtime administration, and overlay-only Linux peer enrollment**—without changing the existing key/state model (`internal/state`, `internal/wgconfig`) or the default overlay (`10.231.77.0/24`).

1. **Package 1 (Existing-Droplet IaC + Parity):** Add an explicit `target_mode` (`"create"` default vs `"existing"`) plus `existing_droplet_id` and `extra_tags` to the shared public input contract (`internal/hubinputs`), CLI (`latchlane infra prepare`), Terraform, and Pulumi Go. In `"existing"` mode, both engines perform **only** a read-only Droplet data-source lookup (`0` managed resources, `firewall_id = ""`, no size lookup, rejecting nonempty `extra_tags` and `alert_email`), while `"create"` mode preserves existing NYC region/size guards, `backups = false`, and applies `extra_tags` solely to the new Droplet.
2. **Package 2 (Existing-Host Preflight, Isolated nftables, Constrained Admin):** Split host privilege into **owner-only bootstrap** (read-only cloud + host preflight, then idempotent SSH installer) and **routine `latchlane-admin`** (dedicated locked account with supplied Ed25519 key, replacing `NOPASSWD:ALL` in **both** `cloud-init.yaml.tmpl` and the existing-host installer). Route all routine admin operations through a root-owned stdin-validated wrapper (`/usr/local/sbin/latchlane-wgctl`) invoked via fixed-verb `sudoers` entries. Replace global `/etc/nftables.conf` + `flush ruleset` in both paths with a dedicated `/etc/nftables.d/latchlane.nft` loaded by `latchlane-nftables.service` that atomically replaces only `table inet latchlane`, leaves non-`wg0` traffic untouched, accounts for competing `DROP` base chains (e.g., Docker `FORWARD`), and keeps `wg0` input open to `@OVERLAY_HUB@` for future host Caddy without public exposure.
3. **Package 3 (Linux Peer Docs & Setup Skill):** Add admin-generated, `scp`-transferred (no QR) runbooks and setup-skill references for **Spark** (`aarch64` Ubuntu 24.04, always-on `wg-quick@wg0`, `--no-install-recommends wireguard-tools` behind Matt's approval gate, `PersistentKeepalive = 25`, `ip_forward = 0`) and **Steam Deck** (SteamOS 3 immutable root, `nmcli connection import type wireguard`, `connection.autoconnect no`, zero `pacman`/root mutations, behind a separate access gate), targeting explicit `--overlay-cidr 10.77.0.0/24` coexisting with LAN `192.0.2.0/24` and CGNAT `<IP_OR_RANGE>`.

---

## 2. Ownership & Firewall Tradeoff

### Resource & Privilege Ownership Matrix

| Domain | `"create"` Mode Owner | `"existing"` Mode Owner |
| --- | --- | --- |
| Droplet, backups, tags, SSH key resource | Latchlane IaC (`backups = false`, `tags = [hub, extra_tags...]`) | **Pre-existing external owner** (IaC data-source read only; weekly backups/tags/attributes untouched) |
| Cloud Firewall | Latchlane IaC (`digitalocean_firewall.hub`, tag-selected to hub tag only) | **Pre-existing external owner** (never created, attached, or imported; `firewall_id = ""`) |
| Monitor Alerts | Latchlane IaC (optional `alert_email`, hub tag only) | **Pre-existing external owner** (`alert_email` rejected in `"existing"` mode) |
| Host bootstrap (`preflight`, `install-existing-hub.sh`, SSH hardening) | `cloud-init` once at boot | **Owner bootstrap privilege** (separate from `latchlane-admin`; gated on Matt's approval + non-root site deploy check) |
| Routine WireGuard ops (`wg0.conf` install/sync, `wg-quick@wg0`, safe reads) | `latchlane-admin` via `/usr/local/sbin/latchlane-wgctl` | `latchlane-admin` via `/usr/local/sbin/latchlane-wgctl` |
| Host nftables | `table inet latchlane` only via `latchlane-nftables.service` | `table inet latchlane` only via `latchlane-nftables.service`; existing Docker/UFW/host tables remain externally owned |
| Peer keys & `.conf` artifacts | Admin workstation (`$STATE_DIR`, `0700`/`0600`, outside Git) | Admin workstation (`$STATE_DIR`, `0700`/`0600`, outside Git) |

### Cloud Firewall Ownership Tradeoff (Existing Mode)
- Verified in `pulumi-digitalocean/sdk/v4@v4.81.0` (`databaseFirewall.go`, `firewall.go`, `getFirewall.go`): neither the Pulumi Go SDK nor the underlying DigitalOcean Terraform provider exposes a standalone `firewall_rule` resource—only whole-firewall ownership (`digitalocean_firewall`).
- Importing `$EXISTING_FIREWALL_ID` into IaC would make Latchlane the authoritative owner of unrelated website HTTPS and SSH rules (risking accidental drift, reordering, or destruction on `destroy`). Creating and attaching a *second* cloud firewall would alter the existing droplet's firewall attachments/tags and could interact unexpectedly with tag-selected firewalls.
- **Decision:** Keep existing cloud firewalls strictly outside IaC ownership. Cloud preflight inspects **all** firewalls covering `$EXISTING_DROPLET_ID` (both direct `droplet_ids` and tag-selected). If UDP `51820` is already present (current expected state), this step is a **strict no-op**. If UDP `51820` is missing, the operator runs an explicitly approved, additive API/CLI command (`POST /v2/firewalls/$EXISTING_FIREWALL_ID/rules` or `doctl compute firewall add-rules "$EXISTING_FIREWALL_ID" --inbound-rules "protocol:udp,ports:51820,address:<IP_OR_RANGE>"`) that never removes or reorders other rules.
- **Tradeoff accepted:** IaC does not reconcile cloud firewall drift in `"existing"` mode; drift is detected by re-running read-only cloud preflight.

---

## 3. Proposed Types, Interfaces, and Files

### Package 1 — Existing-Droplet Mode & IaC Parity

| File | Status | Purpose / Interface Changes |
| --- | --- | --- |
| `internal/hubinputs/inputs.go` | `(MODIFIED)` | Add constants `TargetCreate = "create"`, `TargetExisting = "existing"`. Extend `Inputs` with `TargetMode string` (`json:"target_mode"`), `ExistingDropletID string` (`json:"existing_droplet_id"`), `ExtraTags []string` (`json:"extra_tags"`). Update `Defaults()` (`TargetMode: TargetCreate`, `ExtraTags: []string{}`). Extend `Validate()`: enforce `target_mode ∈ {create, existing}`; in `create`, require `existing_droplet_id == ""`, allow `0..16` distinct `extra_tags` matching `^[A-Za-z0-9][A-Za-z0-9:_-]{0,63}$` and `!= Name`; in `existing`, require `existing_droplet_id` matching `^[1-9][0-9]{0,14}$` (lossless in IEEE-754/HCL/Go `int`), reject `len(ExtraTags) > 0`, reject `AlertEmail != ""`. Keep `AdminCIDRs` and `SSHPublicKey` validated in both modes. |
| `internal/hubinputs/inputs_test.go` | `(NEW)` | Unit tests for `Decode`/`Validate` covering `target_mode`, `existing_droplet_id`, `extra_tags` (valid, duplicates, colliding with `name`, nonempty in `existing`), `alert_email` in `existing`, and `null` rejection. |
| `internal/cli/infra.go` | `(MODIFIED)` | Generalize `cidrs` into repeatable `stringList`. Bind `--target-mode`, `--existing-droplet-id`, and repeatable `--extra-tag` in `prepareFlags.bind`. Ensure `inputs.ExtraTags` marshals as `[]` (never `null`). |
| `internal/cli/cli_test.go` | `(MODIFIED)` | Add `infra prepare` tests for `--target-mode existing --existing-droplet-id ...`, `--extra-tag` in create mode, and exit-2 rejection when `--extra-tag` or `--alert-email` is supplied in existing mode. |
| `infra/digitalocean/deploy.go` | `(MODIFIED)` | Branch on `i.TargetMode`: in `TargetExisting`, parse `ExistingDropletID` via `strconv.Atoi`, invoke `do.LookupDroplet(ctx, &do.LookupDropletArgs{Id: pulumi.IntRef(id)})`, validate `vm.Id == id && vm.Ipv4Address != ""`, register **zero** resources, export the 5 outputs with `firewall_id = ""`. In `TargetCreate`, keep size guard, `Backups: pulumi.Bool(false)`, apply `append([]string{tag.Name}, i.ExtraTags...)` to `Droplet.Tags` only (keeping `Firewall.Tags` and `MonitorAlert.Tags` bound solely to `tag.Name`). |
| `infra/digitalocean/terraform/variables.tf` | `(MODIFIED)` | Add `target_mode` (default `"create"`, `nullable = false`), `existing_droplet_id` (default `""`, `nullable = false`), `extra_tags` (default `[]`, `nullable = false`) with Terraform 1.9+ cross-variable `validation` blocks matching `hubinputs.Validate()` identically (`alert_email` validation also rejects non-empty when `var.target_mode == "existing"`). |
| `infra/digitalocean/terraform/main.tf` | `(MODIFIED)` | Add `locals { is_create = var.target_mode == "create"; is_existing = var.target_mode == "existing" }`. Gate `data.digitalocean_sizes.hub` and all managed resources (`tag`, `ssh_key`, `firewall`, `droplet`) with `count = local.is_create ? 1 : 0`; gate `monitor_alert` with `for_each = local.is_create && var.alert_email != "" ? toset(["memory", "disk"]) : toset([])`. Add `data "digitalocean_droplet" "existing"` with `count = local.is_existing ? 1 : 0`, `id = tonumber(var.existing_droplet_id)`, and `lifecycle { postcondition { condition = tostring(self.id) == var.existing_droplet_id && self.ipv4_address != "" } }`. Apply `concat([digitalocean_tag.hub[0].name], var.extra_tags)` directly on `digitalocean_droplet.hub.tags` only. |
| `infra/digitalocean/terraform/outputs.tf` | `(MODIFIED)` | Preserve the exact 5 string outputs (`hub_public_ipv4`, `hub_endpoint`, `droplet_id`, `firewall_id`, `overlay_hub_address`), selecting `[0]` from managed resources in create mode or `data.digitalocean_droplet.existing[0]` + `""` for `firewall_id` in existing mode. |
| `infra/digitalocean/testdata/input-cases.json` | `(MODIFIED)` | Add defaults (`target_mode`, `existing_droplet_id`, `extra_tags`) to existing full fixtures; add `parity_extra_tags`, `parity_existing_droplet`, `existing_missing_ipv4`, `existing_id_mismatch`, and `invalid_*` fixtures for mode/id/extra-tags/alert-email combinations. |
| `infra/digitalocean/testdata/droplet-responses.json` | `(NEW)` | Shared mock responses for `data.digitalocean_droplet` / `LookupDroplet` (`default`, `existing_missing_ipv4`, `existing_id_mismatch`, using RFC 5737 `198.51.100.10` and synthetic ID `<SYNTHETIC_ID>`). |
| `infra/digitalocean/deploy_test.go` | `(MODIFIED)` | Extend `mocks` to record all `Call` invokes (`[]capturedCall`), handle `digitalocean:index/getDroplet:getDroplet`, support `droplet-responses.json`, and assert zero managed resources + exact `getDroplet` invoke (and zero `getSizes` invoke) in existing mode. |
| `infra/digitalocean/terraform/tests/hub.tftest.hcl` | `(MODIFIED)` | Add `mock_data "digitalocean_droplet"`, runs for all new parity/invalid/postcondition fixtures, and explicit assertions for `length(data.digitalocean_sizes.hub) == 0`, `length(digitalocean_droplet.hub) == 0`, `output.firewall_id == ""`, and `extra_tags` present only on droplet. |
| `infra/digitalocean/parity_test.go` | `(MODIFIED)` | (1) Update `checkTerraformDependencies` to ignore `count` and verify dependency traversal with `[0]` indexing. (2) Extend `planEvent.Plan` and `TestTerraformParity` to extract and canonicalize Terraform **data reads** alongside Pulumi `mocks.Call` invokes so both engines are proven to issue identical data lookups (`getSizes` vs `getDroplet`) in addition to identical managed resources and outputs. |

### Package 2 — Host Policy, Constrained Admin Wrapper, Preflight & Existing-Host Installer

| File | Status | Purpose / Interface Changes |
| --- | --- | --- |
| `infra/digitalocean/host/latchlane.nft.tmpl` | `(NEW)` | Canonical single-table nftables template using atomic replacement (`table inet latchlane` / `delete table inet latchlane` / `table inet latchlane { ... }`): `input` chain (`policy accept; iifname != "wg0" return; tcp dport 22 drop; ip daddr @OVERLAY_HUB@ accept; drop;`), `forward` chain (`policy accept; iifname != "wg0" oifname != "wg0" return; iifname "wg0" oifname "wg0" ip saddr @OVERLAY_CIDR@ ip daddr @OVERLAY_CIDR@ accept; drop;`). Never flushes ruleset. |
| `infra/digitalocean/host/latchlane-nftables.service` | `(NEW)` | Systemd oneshot unit loading `/etc/nftables.d/latchlane.nft` with `After=local-fs.target nftables.service netfilter-persistent.service ufw.service` and `Before=wg-quick@wg0.service`. Never touches `/etc/nftables.conf` or restarts `nftables.service`. |
| `infra/digitalocean/host/latchlane-wgctl` | `(NEW)` | Root-owned (`0755`) constrained wrapper (`bash` with `set -euo pipefail`, `set -f`, `LC_ALL=C`, `umask 077`). Fixed subcommands only: `install-conf`, `sync-conf`, `start`, `stop`, `restart`, `enable`, `disable`, `status`, `show-peers`, `show-handshakes`, `show-transfer`, `show-endpoints`, `show-summary`, `show-nft`. Reads candidate `wg0.conf` from `stdin` (<= 64 KiB), validates against strict allowlist grammar pinned to `/etc/latchlane/hub.env` (`OVERLAY_CIDR`, `OVERLAY_HUB`, `OVERLAY_PREFIX_LEN`, `WG_PORT=51820`), rejects all hooks/options/out-of-overlay IPs, reconstructs clean `wg0.conf` + stripped config without calling `wg-quick strip` on untrusted input, validates via `wg setconf` in an isolated temporary network namespace, atomically writes + `fsync`s `/etc/wireguard/wg0.conf` (`0600` in `0700` dir), and runs `wg syncconf` on `sync-conf`. Never echoes keys or stdin; ignores env overrides when `uid == 0`. |
| `infra/digitalocean/host/sudoers-latchlane-admin` | `(NEW)` | Canonical `/etc/sudoers.d/latchlane-admin` (`0440`): `Defaults:latchlane-admin !requiretty, env_reset, secure_path="/usr/sbin:/usr/bin:/sbin:/bin"` plus explicit fixed-verb `NOPASSWD: /usr/local/sbin/latchlane-wgctl <verb>` lines—no wildcards, no `NOPASSWD:ALL`. |
| `infra/digitalocean/host/preflight-do-cloud.sh` | `(NEW)` | Local read-only DigitalOcean preflight (`doctl` or read-only DO API `GET`) for `$EXISTING_DROPLET_ID`: prints droplet status/region/size/backups/tags/VPC and enumerates **all** associated cloud firewalls (direct + tag-selected), reporting UDP 51820 status (`PRESENT: no-op` vs `MISSING: requires approved additive rule`), TCP 22 restriction cross-checked against `admin_cidrs`, and existing HTTPS rules. Zero mutations. |
| `infra/digitalocean/host/preflight-existing-hub.sh` | `(NEW)` | Host-side strictly read-only SSH inspection script for `$HUB_SSH`: reports OS/kernel, `modinfo wireguard`, `wireguard-tools`/`nftables` presence, UDP listeners (`ss -H -lunp` checking UDP 51820 free), `net.ipv4.ip_forward`, `nft` tables + base-chain hooks/policies, `iptables` backend (`nft` vs `legacy`), Docker daemon/containers/`FORWARD`+`DOCKER-USER` policies, UFW status, `/etc/nftables.conf` + `nftables.service` state, IPv4 routes (overlap check against target overlay), effective `sshd -T` settings, and non-root login/deploy SSH identities for both websites (presence/count/type only, never printing key material). Emits explicit `SSH_HARDENING_GATE` and `FORWARD_DROP_CHAIN_GATE` verdicts. |
| `infra/digitalocean/host/install-existing-hub.sh` | `(NEW)` | Idempotent owner-only bootstrap installer for `$HUB_SSH` (separate from cloud-init): verifies preflight preconditions (UDP 51820 free or already `wg0`, overlay non-overlapping), installs `wireguard-tools`/`nftables` only if missing (`--no-install-recommends`), reconciles locked `latchlane-admin` user + canonical Ed25519 key, writes `/etc/latchlane/hub.env`, installs `latchlane-wgctl`, validates (`visudo -cf`) & installs `sudoers-latchlane-admin`, validates (`nft -c -f`) & loads `/etc/nftables.d/latchlane.nft` via `latchlane-nftables.service`, sets `/etc/sysctl.d/90-latchlane.conf` (`net.ipv4.ip_forward = 1`), optionally installs idempotent `latchlane-docker-forward.service` (single `DOCKER-USER` `-i wg0 -o wg0 -s $CIDR -d $CIDR -j ACCEPT` rule ONLY when `--enable-docker-user-wg0` is explicitly approved after preflight), and applies `/etc/ssh/sshd_config.d/00-latchlane.conf` (`sshd -t`, `sshd -T`, `systemctl reload ssh.service`) LAST and ONLY when `--harden-ssh --confirm-nonroot-site-deploys` are explicitly passed. |
| `infra/digitalocean/cloud-init.yaml.tmpl` & `infra/digitalocean/bootstrap.go` | `(MODIFIED)` | Embed canonical `host/` assets (`latchlane.nft.tmpl`, `latchlane-nftables.service`, `latchlane-wgctl`, `sudoers-latchlane-admin`) via Go `//go:embed` and Terraform `indent(6, file(...))` so both engines and both host paths share one source of truth. Remove `sudo: 'ALL=(ALL) NOPASSWD:ALL'`, remove `/etc/nftables.conf` + `flush ruleset` + `systemctl restart nftables`; validate sudoers with `visudo -cf` and start `latchlane-nftables.service`. |
| `infra/digitalocean/bootstrap_test.go` & `infra/digitalocean/host/wgctl_test.go` | `(NEW)` | Unit tests verifying cloud-init has zero `NOPASSWD:ALL` / `flush ruleset` / `/etc/nftables.conf`, matches canonical `host/` assets, and exhaustively tests `latchlane-wgctl` allowlist validation (accepting real `wgconfig.Hub` outputs, rejecting hooks/bad IPs/bad ports/duplicates/oversized input without leaking keys). |
| `internal/e2e/netns_test.go` | `(MODIFIED)` | Read `/etc/nftables.d/latchlane.nft` from `Bootstrap(inputs)`. Add coexistence assertions: pre-existing `table inet existing_host` survives load, unrelated non-`wg0` veth forwarding succeeds, `wg0` input TCP 22 is dropped, `wg0` input to hub IP succeeds, `wg0` input to non-hub IP is dropped, while retaining existing spoke-to-spoke, out-of-overlay deny, and revocation tests. |

### Package 3 — Linux Peer Docs & Setup Skill

| File | Status | Purpose |
| --- | --- | --- |
| `docs/existing-droplet-hub.md` | `(NEW)` | Operator runbook: existing-droplet IaC lookup, cloud preflight + firewall ownership/optional additive rule step, host preflight, non-root site deploy verification gate, idempotent SSH install, Docker `DOCKER-USER` guidance, future host Caddy on `wg0` notes (no deployment now), and recovery. |
| `docs/linux-peers.md` | `(NEW)` | Linux peer runbook: admin keygen (`--overlay-cidr 10.77.0.0/24`, repo default `10.231.77.0/24` unchanged), `scp`-only transfer (no QR), LAN `192.0.2.0/24` + CGNAT `<IP_OR_RANGE>` coexistence, Spark (`aarch64` Ubuntu 24.04, always-on `wg-quick@wg0`, gated `wireguard-tools` install, keepalive 25, no home forwarding), Steam Deck (SteamOS 3, `nmcli connection import type wireguard`, `connection.autoconnect no`, zero root mutations), and live verification matrix (handshake, ping, MTU/latency, Spark small calls, future outside-home Deck). |
| `docs/solo-quickstart.md` | `(MODIFIED)` | Update hub install/sync/verify commands to use `latchlane-wgctl` (`install-conf`, `sync-conf`, `enable`, `show-handshakes`, `show-peers`, `show-nft`) instead of `sudo -n true`; link `docs/existing-droplet-hub.md` and `docs/linux-peers.md`. |
| `infra/digitalocean/README.md` | `(MODIFIED)` | Document `target_mode`, `existing_droplet_id`, `extra_tags` (create-only), existing-mode read-only contract (`0` managed resources, `firewall_id = ""`), and existing cloud firewall ownership + additive rule step. |
| `.agents/skills/latchlane-setup/SKILL.md` | `(MODIFIED)` | Branch setup flow cleanly for new vs existing droplet and Phone/Crew vs Linux peers (`spark`, `steamdeck`), preserving explicit operator approval gates. |
| `.agents/skills/latchlane-setup/references/interview.md` | `(MODIFIED)` | Collect new vs existing droplet target (`$EXISTING_DROPLET_ID`), explicit overlay (`10.77.0.0/24` vs default `10.231.77.0/24`), and peer platform types. |
| `.agents/skills/latchlane-setup/references/digitalocean.md` | `(MODIFIED)` | Add existing-droplet workflow (read-only lookup, cloud+host preflight, site non-root SSH deploy gate, separate bootstrap vs routine `latchlane-wgctl` verification). |
| `.agents/skills/latchlane-setup/references/linux-peers.md` | `(NEW)` | Skill instructions for Spark (separate `wireguard-tools` approval gate) and Steam Deck (separate access gate, `nmcli` import, `autoconnect no`, immutable root preservation), `scp`-only delivery, and verification gates. |

---

## 4. Data and Control Flow

```text
[Admin Workstation ($STATE_DIR, 0700)]
  1. latchlane init --tier solo --iac <tf|pulumi> --overlay-cidr 10.77.0.0/24
  2. latchlane infra prepare --target-mode existing --existing-droplet-id "$EXISTING_DROPLET_ID" \
       --name <hub> --ssh-public-key-file <ed25519.pub> --admin-cidr <home-egress/32>
       └─ writes public $STATE_DIR/iac/inputs.tfvars.json (extra_tags:[], alert_email:"")

  3. [Gate 1: Matt approves read-only plan]
     Terraform / Pulumi (data.digitalocean_droplet / LookupDroplet ONLY, 0 managed resources)
       └─ outputs: hub_public_ipv4, hub_endpoint (<ipv4>:51820), droplet_id, firewall_id="", overlay_hub_address=10.77.0.1

  4. [Read-only Preflight (zero mutations)]
     preflight-do-cloud.sh ($EXISTING_DROPLET_ID)  ──▶ confirms backups, all direct+tag firewalls, UDP 51820 no-op (or flags additive step)
     preflight-existing-hub.sh ($HUB_SSH)          ──▶ confirms OS, UDP 51820 free, nft/Docker/FORWARD chains, both websites' non-root deploy keys

  5. [Gate 2: Matt approves host bootstrap (and optional DOCKER-USER / SSH hardening flags)]
     Owner bootstrap SSH ($HUB_SSH) runs install-existing-hub.sh
       ├─ installs wireguard-tools/nftables if absent
       ├─ creates locked latchlane-admin + Ed25519 key + /etc/latchlane/hub.env
       ├─ installs /usr/local/sbin/latchlane-wgctl + /etc/sudoers.d/latchlane-admin (visudo -cf)
       ├─ loads /etc/nftables.d/latchlane.nft via latchlane-nftables.service (atomic table inet latchlane only)
       ├─ sets net.ipv4.ip_forward=1 (/etc/sysctl.d/90-latchlane.conf)
       └─ (after non-root site deploy check) applies 00-latchlane.conf + sshd -t/-T + reload ssh.service

  6. [Routine Hub Config Install / Sync (least-privilege latchlane-admin)]
     latchlane peer add spark && latchlane peer add steamdeck
     latchlane render hub  ──▶ $STATE_DIR/rendered/wg0.conf (0600)
     ssh "$HUB_SSH" sudo /usr/local/sbin/latchlane-wgctl install-conf < "$STATE_DIR/rendered/wg0.conf"
       └─ stdin -> strict allowlist parse (pinned to hub.env) -> netns wg setconf dry-run -> atomic /etc/wireguard/wg0.conf
     ssh "$HUB_SSH" sudo /usr/local/sbin/latchlane-wgctl enable
     (Future peer add/remove uses: ... latchlane-wgctl sync-conf < "$STATE_DIR/rendered/wg0.conf")

  7. [Gate 3: Matt approves Spark wireguard-tools install]
     latchlane render peer spark --endpoint "$ENDPOINT"
     scp (0600) -> $SPARK_SSH -> /etc/wireguard/wg0.conf (0600), delete transfer copy
     systemctl enable --now wg-quick@wg0  (keepalive 25, AllowedIPs 10.77.0.0/24, ip_forward=0)

  8. [Gate 4: Matt approves Steam Deck access]
     latchlane render peer steamdeck --endpoint "$ENDPOINT"
     scp (0600) -> $DECK_SSH temp 0700 dir -> nmcli connection import type wireguard file ...
     nmcli connection modify <name> connection.autoconnect no && rm -f <temp.conf>
     (Manual on-demand: nmcli connection up/down <name>; zero immutable-root/pacman changes)
```

---

## 5. Ordered Work Units

Implementation starts **only after** plan approval; live cloud/host actions remain behind separate Matt approval gates; foundation PR #1 merge remains a separate future integration gate.

1. **WU-1 (Package 1 — Shared Inputs & CLI):** Implement `TargetMode`, `ExistingDropletID`, and `ExtraTags` in `internal/hubinputs/inputs.go`, add `internal/hubinputs/inputs_test.go`, wire CLI flags in `internal/cli/infra.go`, and extend `internal/cli/cli_test.go`.
2. **WU-2 (Package 1 — Terraform & Pulumi Parity):** Implement existing-droplet lookup and create-only `extra_tags` in `infra/digitalocean/deploy.go` and `infra/digitalocean/terraform/{variables,main,outputs}.tf`; add `testdata/droplet-responses.json`; extend `deploy_test.go`, `hub.tftest.hcl`, and `parity_test.go` (including `count` dependency handling and data-read parity). Verify with `verify-offline.sh`.
3. **WU-3 (Package 2 — Canonical Host Policy & `latchlane-wgctl`):** Author `infra/digitalocean/host/{latchlane.nft.tmpl,latchlane-nftables.service,latchlane-wgctl,sudoers-latchlane-admin}`, wire them into `infra/digitalocean/cloud-init.yaml.tmpl`, `bootstrap.go`, and `terraform/main.tf` (maintaining byte-for-byte `user_data` parity), add `bootstrap_test.go` and `host/wgctl_test.go`, and extend `internal/e2e/netns_test.go`.
4. **WU-4 (Package 2 — Existing-Host Preflight & Idempotent Installer):** Author `infra/digitalocean/host/{preflight-do-cloud.sh,preflight-existing-hub.sh,install-existing-hub.sh}` with `shellcheck`/syntax verification and unit/dry-run validation tests (ensuring zero mutations in preflight, idempotent re-run safety, Docker/UFW detection, and explicit SSH hardening confirmation gate).
5. **WU-5 (Package 3 — Docs & Setup Skill):** Add `docs/existing-droplet-hub.md`, `docs/linux-peers.md`, and `.agents/skills/latchlane-setup/references/linux-peers.md`; update `docs/solo-quickstart.md`, `infra/digitalocean/README.md`, and `.agents/skills/latchlane-setup/{SKILL.md,references/interview.md,references/digitalocean.md}`.
6. **WU-6 (Offline Quality Gate):** Run full repository lint, vet, race tests, offline IaC parity, and (where root/netns available) Linux namespace integration tests.
7. **WU-7 (Deferred Operational Gates — Not Authorized by Planning):**
   - Gate A (Matt via infra owner): Cloud + host read-only preflight, IaC read-only plan/apply, existing-host install, hub `wg0.conf` install/enable.
   - Gate B (Matt): Spark `wireguard-tools` install, enrollment, handshake/ping/MTU/latency/small-call verification.
   - Gate C (Matt): Steam Deck enrollment (`nmcli` import, `autoconnect no`), home + future outside-home verification.
   - Gate D: Foundation PR #1 merge / branch integration.

---

## 6. Error Handling and Recovery

| Failure Scenario | Built-in Prevention | Recovery Path |
| --- | --- | --- |
| Existing Droplet ID wrong / missing IPv4 | Terraform `postcondition` + Pulumi `Deploy` check fail before outputting; zero managed resources created. | Correct `--existing-droplet-id` and re-run `infra prepare` + plan. |
| Non-empty `extra_tags` or `alert_email` in `existing` mode | Rejected at `hubinputs.Validate()`, CLI `infra prepare`, and Terraform `variables.tf` before any provider call. | Remove `--extra-tag` / `--alert-email` for existing mode. |
| Docker `FORWARD` `policy DROP` blocks spoke-to-spoke traffic | Preflight explicitly reports `FORWARD` policy and `DOCKER-USER` state before any change. | With Matt's approval, enable single `DOCKER-USER` rule (`-i wg0 -o wg0 -s 10.77.0.0/24 -d 10.77.0.0/24 -j ACCEPT`) via `latchlane-docker-forward.service`; rollback is deleting that one rule (`iptables -D DOCKER-USER ...`) + disabling unit. |
| SSH hardening risks breaking a website deploy or locking out owner | Hardening runs **last**, requires `--harden-ssh --confirm-nonroot-site-deploys`, checks `sshd -t` and effective `sshd -T`, and uses `reload` (preserving current session). | Operator verifies new SSH logins for `latchlane-admin` and both site deploy users in a second terminal before closing bootstrap session; fallback is removing `/etc/ssh/sshd_config.d/00-latchlane.conf` + `systemctl reload ssh.service` via open session or DigitalOcean web console. |
| Malformed/malicious `wg0.conf` fed to `latchlane-wgctl` | Strict stdin allowlist + pinned `hub.env` check + isolated netns `wg setconf` dry-run reject before touching `/etc/wireguard/wg0.conf`. | Existing `/etc/wireguard/wg0.conf` and live `wg0` remain completely untouched; error reports reason without echoing private keys. |
| `sync-conf` fails after writing durable `/etc/wireguard/wg0.conf` | Never rolls back (preventing restoration of revoked peers). | Retain durable file, inspect via `latchlane-wgctl status`/`show-peers`, retry `sync-conf` or `restart` over SSH. |
| `install-existing-hub.sh` interrupted mid-run | Every step is idempotent (atomic file replaces, `visudo -cf`, `nft -c -f`, `table inet latchlane` atomic replace); never flushes host nftables or restarts Docker/web services. | Re-run script safely; full host rollback disables `wg-quick@wg0` + `latchlane-nftables.service`, runs `nft delete table inet latchlane`, removes `/etc/wireguard/wg0.conf` and `/etc/sysctl.d/90-latchlane.conf` (only if `ip_forward` was originally `0`). |
| Steam Deck `nmcli` connection misconfigured or drops after SteamOS update | `connection.autoconnect no` ensures network never breaks on boot; no immutable root files modified. | `nmcli connection delete <name>` cleanly removes profile; re-import fresh `.conf` from `$STATE_DIR` via `scp` if a SteamOS A/B update clears `/etc/NetworkManager/system-connections/`. |

---

## 7. Acceptance Checks & Exact Verification Commands

### Offline Automated Verification (Repo CI + Local)
```sh
# 1. Go formatting, lint, vet, race tests (matches .github/workflows/ci.yml)
test -z "$(gofmt -l cmd internal infra)"
golangci-lint run ./...
go vet ./...
go test -race ./...

# 2. DigitalOcean Terraform + Pulumi Go parity (matches CI terraform-parity job)
bash infra/digitalocean/verify-offline.sh

# 3. Shell syntax & static analysis for new host scripts (when shellcheck installed)
bash -n infra/digitalocean/host/latchlane-wgctl \
        infra/digitalocean/host/preflight-do-cloud.sh \
        infra/digitalocean/host/preflight-existing-hub.sh \
        infra/digitalocean/host/install-existing-hub.sh
shellcheck infra/digitalocean/host/latchlane-wgctl \
           infra/digitalocean/host/preflight-do-cloud.sh \
           infra/digitalocean/host/preflight-existing-hub.sh \
           infra/digitalocean/host/install-existing-hub.sh

# 4. Linux network-namespace integration test (root/CAP_NET_ADMIN Linux host)
sudo LATCHLANE_WG_INTEGRATION=1 go test -v -count=1 ./internal/e2e/...
```

### Live Gated Acceptance Checks (Executed Only After Matt's Respective Approvals)
- **Existing Hub Cloud & Host Preflight (Read-Only):**
  ```sh
  bash infra/digitalocean/host/preflight-do-cloud.sh "$EXISTING_DROPLET_ID" "$STATE_DIR/iac/inputs.tfvars.json"
  ssh "$HUB_SSH" 'bash -s' -- 10.77.0.0/24 < infra/digitalocean/host/preflight-existing-hub.sh
  ```
  *Pass criteria:* weekly backups reported intact; all direct+tag firewalls enumerated; UDP `51820` confirmed open (no-op) and zero UDP `51820` listener; both websites' non-root SSH deploy accounts verified; Docker/UFW `FORWARD` policy recorded; `10.77.0.0/24` absent from routes.
- **Hub Post-Install & Constrained Admin Verification:**
  ```sh
  # Confirm latchlane-admin cannot run arbitrary root commands (must exit non-zero)
  ssh "$HUB_SSH" 'sudo -n id' && echo "FAIL: unrestricted sudo" || echo "PASS: constrained sudo"
  # Confirm allowed read-only verbs work and reveal no private keys
  ssh "$HUB_SSH" 'sudo /usr/local/sbin/latchlane-wgctl show-nft'
  ssh "$HUB_SSH" 'sudo /usr/local/sbin/latchlane-wgctl show-peers'
  ssh "$HUB_SSH" 'sudo /usr/local/sbin/latchlane-wgctl show-handshakes'
  ```
  *Pass criteria:* `sudo -n id` denied; `inet latchlane` present while pre-existing tables/Docker/websites remain intact and serving HTTPS; `sshd -T` confirms `permitrootlogin no`, `passwordauthentication no`, `kbdinteractiveauthentication no`; both website deploy keys still authenticate.
- **Spark Peer Verification (After Spark Package-Install Gate):**
  ```sh
  # Handshake on hub + Spark
  ssh "$HUB_SSH" 'sudo /usr/local/sbin/latchlane-wgctl show-handshakes'
  ssh "$SPARK_SSH" 'sudo wg show wg0 latest-handshakes && sysctl -n net.ipv4.ip_forward'
  # Overlay ping, latency, and DF MTU check (default 1420 -> 1392 ICMP payload)
  ssh "$SPARK_SSH" 'ping -c 10 10.77.0.1 && ping -M do -s 1392 -c 5 10.77.0.1'
  # Coexistence: LAN 192.0.2.0/24, CGNAT 100.64/10, default route unchanged; TCP 22 on wg0 blocked
  ssh "$SPARK_SSH" 'ip -4 route get 10.77.0.1 && ip -4 route get <IP_OR_RANGE> && ip -4 route show default'
  ssh "$SPARK_SSH" 'timeout 3 bash -c "</dev/tcp/10.77.0.1/22"' && echo "FAIL" || echo "PASS: wg0 ssh blocked"
  ```
  Plus a small secret-free service call targeting Spark's overlay IP (`10.77.0.2`) from an enrolled peer/hub over the overlay.
- **Steam Deck Verification (After Deck Access Gate + Future Outside-Home Check):**
  ```sh
  # Confirm autoconnect is off and no default route hijack
  ssh "$DECK_SSH" 'nmcli -f connection.id,connection.autoconnect,ipv4.routes connection show latchlane'
  # Manual activation, handshake, ping to hub & Spark, DF MTU, latency, small secret-free call to 10.77.0.2
  ssh "$DECK_SSH" 'nmcli connection up latchlane && ping -c 10 10.77.0.1 && ping -c 10 10.77.0.2 && ping -M do -s 1392 -c 5 10.77.0.2'
  # Disconnect + reboot persistence check (remains down after reboot; profile intact)
  ssh "$DECK_SSH" 'nmcli connection down latchlane'
  ```
  Repeat from an outside-home network (cellular/external Wi-Fi) when the Deck is tested away from home to verify NAT traversal with `PersistentKeepalive = 25`.

---

## 8. Key Tradeoff

- **Dedicated `latchlane-wgctl` stdin wrapper + strict allowlist vs. raw `sudo` on `wg-quick`/`install`/`wg`:**
  - *Benefit:* Completely closes `wg-quick` `PostUp`/`PreUp` RCE, symlink/TOCTOU arbitrary file writes, and `wg showconf`/`dump` private-key disclosure—in **both** cloud-init and existing-host paths.
  - *Cost:* `latchlane-wgctl` intentionally accepts only the exact schema emitted by `internal/wgconfig/render.go` (`PrivateKey`, pinned `Address`, `ListenPort = 51820`, and per-peer `PublicKey` + `/32` `AllowedIPs` within `OVERLAY_CIDR`). Any future WireGuard feature (e.g., `PresharedKey`, IPv6, custom MTU) must explicitly extend both `render.go` and `latchlane-wgctl`'s allowlist in lockstep (which is also enforced by `wgctl_test.go`).

---

## 9. Rejected Credible Alternative

- **Alternative considered:** Manage the existing droplet's WireGuard exposure in IaC by either (a) creating a second `digitalocean_firewall` attached to `$EXISTING_DROPLET_ID` for UDP 51820, or (b) importing `$EXISTING_FIREWALL_ID` into Terraform/Pulumi state and adding an inbound rule, and running host setup via a Terraform `remote-exec` provisioner / Ansible playbook.
- **Why rejected:**
  1. Creating or importing a cloud firewall violates the hard constraint never to create/attach/import firewalls in existing mode and risks modifying or deleting live website HTTPS/SSH rules on drift or `destroy`.
  2. Coupling host SSH mutation to `terraform apply` via `remote-exec` conflates cloud read-only discovery with privileged host mutation, breaks Terraform/Pulumi parity, and eliminates the clean approval boundary between read-only preflight and host bootstrap.
  3. Introducing Ansible adds a new runtime/toolchain dependency outside the Go + shell + Terraform/Pulumi stack already in the repository.

---

## 10. Uncertainties That Would Change This Recommendation & Unverified Claims

1. **`[UNVERIFIED]` Live existing-host firewall & Docker `FORWARD` chain layout:** We have not probed the live `$HUB_SSH` host. If Docker (or UFW) enforces `FORWARD` `policy DROP`, `table inet latchlane`'s `accept` cannot override it—requiring the preflight-gated `latchlane-docker-forward.service` single `DOCKER-USER` rule (or targeted UFW route rule). Conversely, if no competing `DROP` chain exists, no `DOCKER-USER`/UFW touch is needed at all.
2. **`[UNVERIFIED]` Live existing-host SSH deploy identities for both websites:** If preflight reveals either website currently deploys as `root` or via password auth (or uses an `AllowUsers` list excluding `latchlane-admin`), SSH hardening **must pause** until that site's deploy key is migrated to a non-root user and/or `AllowUsers` is reconciled.
3. **`[UNVERIFIED]` Terraform 1.17.3 `test -json -verbose` data-source JSON path:** Because the `terraform` binary is not installed in this probe environment, whether `command = plan` with `override_during = plan` emits read `data.digitalocean_droplet` attributes under `test_plan.prior_state.values.root_module.resources` vs `test_plan.planned_values.root_module.resources` must be confirmed during WU-2 when running `verify-offline.sh` against Terraform 1.17.3 (and both Terraform 1.9+ cross-variable `validation` and data-source `postcondition` behavior under `mock_provider` will be confirmed in that same run).
4. **`[UNVERIFIED]` Steam Deck SteamOS 3 NetworkManager version, polkit permissions, and A/B update persistence:** Whether `deck` can run `nmcli connection up/down` without `sudo`, whether `nmcli connection import type wireguard` sets `ipv4.never-default` cleanly on SteamOS 3's exact NM build, and whether `/etc/NetworkManager/system-connections/` survives SteamOS A/B image updates remain live acceptance gaps. If SteamOS A/B updates wipe imported NM profiles, the recommendation would expand to include a user-home re-import helper (still without touching the immutable root).
5. **`[UNVERIFIED]` Path MTU across the owner's ISP / cellular hotspot:** If DF probes at `-s 1392` fragment over PPPoE or mobile CGNAT during Spark or outside-home Deck testing, lowering MTU would become a follow-on requirement (currently explicitly out of scope).
