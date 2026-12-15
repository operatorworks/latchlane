# Proposal: existing-droplet relay and Linux peers (packages 1–3)

## Central idea
Existing-droplet mode keeps the relay separate from everything already on the host:

- **Infrastructure as code (IaC):** Terraform and Pulumi only read data sources. Existing mode has **zero managed resources**, so neither tool can ever change the droplet, its weekly backups, its tags or its firewalls.
- **Cloud check:** a pure Go command, `infra check-cloud`, evaluates cloud-firewall coverage from JSON that the operator saves with `doctl`. latchlane never handles a token.
- **Host install:** an SSH script that runs in phases (read-only preflight → install → separate SSH hardening). It is generated from the same cloud-init template that new droplets use, so new and existing hosts get byte-identical files: a constrained sudo wrapper, a dedicated `inet latchlane` table loaded by its own systemd unit, and drop-ins.
- **Linux peers:** stay on the existing state, key and render model.

## Ownership
| Asset | Owner | Who changes it |
|---|---|---|
| Inputs schema, IaC, host assets, CLI, docs, skill | latchlane repo | Implementer (later, after approval) |
| Existing droplet, its backups, tags, existing cloud firewall | Matt (via infra owner) | Read only, except the one documented additive UDP rule step (operator-run) |
| `inet latchlane` table, `latchlane-*` units, wrapper, sudoers fragment, `latchlane-admin`, `/etc/wireguard` | latchlane host script | Owner bootstrap account (full sudo), not `latchlane-admin` |
| `wg0.conf` lifecycle | `latchlane-admin`, through the root-owned wrapper only | Routine admin |
| Spark `wg-quick@wg0`, Deck NetworkManager profile | Matt | Separate gates |

**Firewall ownership tradeoff:** latchlane never imports or attaches a firewall.

- **Cost:** latchlane cannot repair drift. If someone deletes the UDP rule, latchlane can only detect it, through a `check-cloud` or plan failure.
- **Benefit:** a future apply can never remove or reorder the site's SSH and HTTPS rules. It also can't fight whatever else manages that firewall, or change which firewalls select the droplet by tag.
- **When the UDP rule is missing:** DigitalOcean's additive `POST /v2/firewalls/{id}/rules` (`doctl compute firewall add-rules`) is the only write. It's a documented operator step and runs only when `check-cloud` reports the rule absent. When the rule is present, the step is skipped (a strict no-op).

## Grounding (verified in the checkout)
- `hubinputs.Inputs` has eight fields. `prepare` marshals them with v1 `encoding/json`, and `Decode` rejects `null`.
- Terraform builds cloud-init with `replace()` on `../cloud-init.yaml.tmpl`. `variables.tf` already reads `../../../internal/netpolicy/reserved.json`, which is the precedent for moving the template.
- Pulumi SDK v4.81.0 has `LookupDroplet(&LookupDropletArgs{Id *int})`, returning `Ipv4Address`, `Status`, `Tags`, `Backups`, `Region`. It also has `LookupFirewall(&LookupFirewallArgs{FirewallId string})`, returning `DropletIds`, `Tags`, `InboundRules` (`Protocol`, `PortRange`, `SourceAddresses`, `Action *string`).
- Mock invoke tokens: `digitalocean:index/getDroplet:getDroplet` and `digitalocean:index/getFirewall:getFirewall`.
- `overlay.Parse("10.77.0.0/24")` passes the reserved list. `init --overlay-cidr` already exists.
- `internal/e2e/netns_test.go:144` reads cloud-init `write_files` for `/etc/nftables.conf`, so it must follow the file's new path.
- The quickstart tells admins to run `sudo -n true`. That stops working once sudo is constrained.
- **Unverified:** whether provider 2.109.0's `digitalocean_firewall` data source exposes `droplet_ids`, `tags` and `inbound_rule` the way the Pulumi bridge does. Check with `terraform providers schema -json` before writing the postconditions.

## Proposed interfaces and files

### Package 1: IaC existing mode
**`internal/hubinputs/inputs.go`** (modified) adds four fields:
- `Target string json:"target"`: `"new"` (default) or `"existing"`.
- `ExistingDropletID int json:"existing_droplet_id"`: default 0.
- `ExistingFirewallID string json:"existing_firewall_id"`: default `""`, UUID pattern.
- `ExtraTags []string json:"extra_tags"`: default `[]string{}`. It must be non-nil, because v1 marshals a nil slice as `null` and `Decode` would then reject the file. Pattern `^[A-Za-z0-9:_-]{1,255}$`, distinct, not equal to `Name`, at most 10.

`Validate` cross-rules:
- **existing:** ID ≥ 1, firewall UUID present, `extra_tags` empty, `alert_email` empty. Tag-based alerts would need a tag, and that is a decision I flagged.
- **new:** the existing ID and firewall must be zero or empty.
- Region, size and budget keep their current validation. In existing mode they are ignored, so the operator never has to supply the droplet's real region.

**`internal/cli/infra.go`** (modified) adds flags `--target`, `--existing-droplet-id`, `--existing-firewall-id` and a repeatable `--extra-tag`. The `prepared` output adds `target`.

**`infra check-cloud --droplet-json PATH --firewalls-json PATH --json`** (new CLI action) is backed by a new **`internal/cloudcheck`** package:
- `type Droplet{ID int; Tags []string; Backups bool; Status string}`
- `type Rule{Protocol, Ports, Action string; Sources []string}`
- `type Firewall{ID string; DropletIDs []int; Tags []string; Inbound []Rule}`
- `func Applies(Firewall, Droplet) bool`: true if `droplet_ids` contains the droplet, or the firewall's tags intersect the droplet's tags.
- `func AllowsWireGuard([]Firewall, Droplet) (bool, error)`: fails closed on any rule whose `Action` is non-empty and not `allow`.
- `func Summarize(...) Report`, which reports:
  - which firewalls apply, and whether by ID or by tag (counts and IDs only)
  - UDP 51820 coverage from `<IP_OR_RANGE>`
  - number of SSH source CIDRs and whether any is open, with no addresses printed
  - whether HTTPS is public
  - whether backups are enabled
  - status

The parser accepts the API shapes (`{"firewalls":[...]}` and `{"droplet":{...}}`) and the raw `doctl -o json` arrays. Whether doctl's field names match the API exactly is **unverified**; cover both with fixtures.

**`infra/digitalocean/existing.go`** (new) holds `deployExisting(ctx, i)`. It does `LookupDroplet` and `LookupFirewall`, maps the results into `cloudcheck` types, and requires all of:
- droplet status `active`
- a non-empty IPv4 address
- `Applies(firewall, droplet)`
- `AllowsWireGuard`

On success it returns the same five outputs: the droplet's IPv4, `ip:51820`, `strconv.Itoa(id)`, the firewall ID echoed back, and the overlay hub address. It registers no resources.

`Deploy` branches on target first, so the size lookup and budget check happen only in new mode. In new mode, droplet `Tags` becomes `{tag.Name} + ExtraTags`. The firewall's tags stay the hub tag only, and `Backups` stays `false`.

**Terraform `main.tf`, `variables.tf`, `outputs.tf`** (modified):
- **Locals:** `existing = var.target == "existing"`.
- **New mode:** `count = local.existing ? 0 : 1` on `digitalocean_sizes`, `tag`, `ssh_key`, `firewall` and `droplet`. Alerts use `for_each` with an existing-mode guard.
- **Existing mode:** `data "digitalocean_droplet" "existing" { count = local.existing ? 1 : 0; id = var.existing_droplet_id }` and `data "digitalocean_firewall" "existing" { count …; firewall_id = var.existing_firewall_id }`.
- **Postconditions** on the firewall data source:
  - It applies to the droplet: `contains(self.droplet_ids, …) || length(setintersection(self.tags, data.digitalocean_droplet.existing[0].tags)) > 0`.
  - A UDP 51820 rule allows `<IP_OR_RANGE>`. The error message points to the additive operator step.
- **Droplet postcondition:** status is active.
- **Droplet tags:** `concat([digitalocean_tag.hub[0].name], var.extra_tags)`.
- **Outputs:** use `one(concat(digitalocean_droplet.hub[*].ipv4_address, data.digitalocean_droplet.existing[*].ipv4_address))`. This avoids `try()` masking errors, and it avoids relying on conditional branch evaluation, which is unverified.
- **New variables:** `target`, `existing_droplet_id` (number, default 0), `existing_firewall_id` (default `""`), `extra_tags` (`list(string)`, default `[]`, nullable false). Each gets validation matching Go, cross-referencing the other variables (allowed on 1.17).

**Shared test data** (new) `infra/digitalocean/testdata/existing-responses.json` holds droplet and firewall mock values keyed by fixture name: `by_id`, `by_tag`, `missing_udp`, `unattached`, `deny_action`. Both the tftest `override_data` blocks and the Go mocks read it.

**Tests** (modified):
- **`deploy_test.go`:**
  - `mocks.Call` handles the two new tokens and records `invokes []struct{Token string; Args map[string]any}`.
  - Expected resource counts depend on mode (existing = 0).
  - Endpoint fixture is `192.0.2.20:51820` for existing mode.
  - Fixtures whose names don't start with `parity_` or `invalid_` already mean "error with zero registrations". The existing failure cases (`existing_missing_udp` and the others) slot into that.
- **`parity_test.go`:**
  - `checkTerraformDependencies` skips `count` the same way it skips `for_each`. References like `digitalocean_tag.hub[0]` still resolve to `digitalocean_tag.hub` because `ref[1]` is unchanged.
  - New `checkTerraformData` parses the data blocks and asserts the gated set: sizes on create, droplet and firewall on existing.
  - The Go side asserts the invoke set per mode: new → {getSizes}, existing → {getDroplet{id}, getFirewall{firewallId}}.
  - The managed-resource comparison already proves "no managed resources" for existing runs.
  - Optional: decode `prior_state` from `test_plan` to compare read values. Whether `test_plan` includes it is **unverified**.
- **`input-cases.json` and `hub.tftest.hcl`** (modified) need these runs, plus a baseline that carries all four new variables at their defaults:
  - `parity_existing_by_id`, `parity_existing_by_tag`, `parity_new_extra_tags`
  - `existing_missing_udp`, `existing_unattached`, `existing_deny_action`, each with `expect_failures = [data.digitalocean_firewall.existing]`. Whether data sources are accepted there is **unverified**; the fallback is to put the postconditions on outputs.
  - `invalid_existing_extra_tags`, `invalid_existing_alert`, `invalid_existing_no_id`, `invalid_new_with_existing_id`, `invalid_extra_tag`

### Package 2: Shared host assets and existing-host script
**`internal/hostassets/`** (new): the template moves to `internal/hostassets/cloud-init.yaml.tmpl`. Terraform's `file()` path changes to match. `digitalocean.Bootstrap` delegates to `hostassets.CloudInit(i)`. The placeholders stay `@SSH_PUBLIC_KEY@`, `@OVERLAY_CIDR@` and `@OVERLAY_HUB@`, so `user_data` parity is preserved.

Its `write_files` become the single source of these files:

**`/etc/latchlane/latchlane.nft`** replaces the old `flush ruleset` / `/etc/nftables.conf`. It is an atomic replace of the latchlane table only:
```
table inet latchlane
delete table inet latchlane
table inet latchlane {
  set wg_tcp { type inet_service; elements = { 443 } }   # future host Caddy on wg0; closed until something listens
  chain input {
    type filter hook input priority filter; policy accept;
    iifname != "wg0" accept                  # local to this chain; other chains still decide
    ct state established,related accept
    ip saddr != @OVERLAY_CIDR@ drop
    ip daddr @OVERLAY_HUB@ icmp type echo-request accept
    ip daddr @OVERLAY_HUB@ tcp dport @wg_tcp accept
    drop                                      # TCP 22 and everything else on wg0
  }
  chain forward {
    type filter hook forward priority filter; policy accept;
    iifname != "wg0" oifname != "wg0" accept # unrelated (Docker) forwarding untouched
    iifname "wg0" oifname "wg0" ip saddr @OVERLAY_CIDR@ ip daddr @OVERLAY_CIDR@ accept
    drop                                      # wg0<->eth0/docker0 both directions
  }
}
```
Every policy is `accept`. Only the drops are final, and they are scoped to wg0, so this table cannot affect unrelated traffic. Its accepts don't override other chains' drops (see the nftables manual). A Docker-published port reached on `10.77.0.1` is DNAT'd and then forwarded wg0→docker0, which this table drops, so container ports are not exposed to the overlay.

**Units:**
- `latchlane-nft.service`: oneshot, `RemainAfterExit`, `After=nftables.service`, `Before=wg-quick@wg0.service`. `ExecStart` and `ExecReload` run `nft -f` on the file; `ExecStop` deletes only the latchlane table.
- `wg-quick@wg0.service.d/latchlane.conf`: `BindsTo=` and `After=latchlane-nft.service`, so wg0 can never run without the table.

**Sudo wrapper:**
- `/usr/local/sbin/latchlane-wg` (0755, root-owned POSIX sh). It sets a fixed `PATH`, `umask 077` and `LC_ALL=C`, and accepts exactly one argument from this list:
  - `install`: reads stdin up to 64 KiB, validates it, writes `wg0.conf.new` (0600), keeps `.prev`, renames it into place, and runs `systemctl reload wg-quick@wg0` if wg0 is active.
  - `sync`: reload only.
  - `up` (`enable --now`), `down` (`disable --now`), `restart`.
  - `status`: `is-active` and `is-enabled` only.
  - `show`: `wg show wg0 latest-handshakes`, `transfer` and `listen-port`. It omits endpoints because they contain real peer IPs, and private keys are never printed.
  - `rules`: `nft list table inet latchlane`.
  - `rollback`.
- `/usr/local/lib/latchlane/wg-validate.awk` is an allowlist grammar matching `wgconfig.Hub` output byte for byte:
  - `[Interface]`
  - `PrivateKey = <44-char base64>`
  - `Address = $HUB/$BITS`, matched exactly against the root-owned `/etc/latchlane/overlay.env`
  - `ListenPort = 51820`
  - Then repeated `[Peer]` / `PublicKey` / `AllowedIPs = <spoke in overlay>/32` blocks with no duplicates.
  - Every other key is rejected: `PostUp`/`PreUp`/`PostDown`/`PreDown`, `Table`, `SaveConfig`, `DNS`, `FwMark`, `MTU`, `Endpoint`, `PresharedKey`. So are CR and NUL characters.
  - Error messages give only the line number, never the content.
  - No `{n}` regex intervals, because mawk support is **unverified**; lengths are checked with `length()`.
- Sudoers: `/etc/latchlane/sudoers.staged` holds `latchlane-admin ALL=(root) NOPASSWD:` plus a `Cmnd_Alias` listing each exact `latchlane-wg <subcommand>`. It is only installed into `/etc/sudoers.d/latchlane-admin` (0440) after `visudo -cf` passes. The cloud-init `users:` entry drops `sudo:` entirely, which replaces NOPASSWD:ALL on the new-droplet path.

**Other files** stay as today: `/etc/ssh/sshd_config.d/00-latchlane.conf`, `/etc/sysctl.d/90-latchlane.conf`, `/etc/latchlane/overlay.env`.

**`hostassets.HostScript(i) ([]byte, error)`** (new) requires `target=existing`. It parses the rendered cloud-init with yaml.v3 (already in `go.mod`) and emits a deterministic bash script. The script has a constants header, an allowlisted set of payload heredocs (with a guard against delimiter collisions and sha256 checks), and an embedded `existing-host.sh.tmpl` holding the phase logic. The CLI command `infra host-script --json` writes `$STATE_DIR/iac/latchlane-host.sh`. It is public: the only key in it is the admin public key.

**Phases.** Each phase is idempotent; mutating phases are dry-run unless given `--apply`.

1. **`preflight [--deploy-user U]...`**
   - **Read-only, as root via the owner's sudo.** It writes nothing on the host and prints a summary that the operator saves under `$STATE_DIR/hub-preflight/`.
   - **What it reports:**
     - OS: ID, version, arch, kernel; `modinfo wireguard`; wireguard-tools and nft present
     - `nft list tables`, plus `nft list chains` reduced to table/chain/hook/priority/policy and rule counts, with no addresses
     - legacy iptables: read only if `/proc/net/ip_tables_names` exists, to avoid loading modules
     - `update-alternatives` iptables backend
     - ufw/firewalld state
     - nftables.service enabled, and whether its conf contains `flush ruleset`
     - existing latchlane table or wg0
     - `ss -Hulnp` (anything on 51820?) and a TCP listener port set with bind scope (for the future Caddy port)
     - `ip_forward`
     - Docker: active, container count, `ip filter FORWARD` policy, DOCKER-USER present, `daemon.json` keys only
     - `sshd -T` values for root and password login
     - root's `authorized_keys` count and recent accepted root public-key logins (counts only)
     - per deploy user: exists, key count, `sudo -l -U` summary, last accepted public-key login within 30 days (from journalctl)
     - whether `latchlane-admin` already exists and what it is granted
   - **Exit codes:** 0, or 10 with block codes:
     - `UDP51820_IN_USE`
     - `LEGACY_IPTABLES_RULES`
     - `INPUT_DROP_POLICY` (ufw or another input chain at policy drop without a 51820 allow)
     - `IP_FORWARD_OFF` (needs `--allow-enable-ip-forward`)
     - `ADMIN_PREEXISTS_WITH_GRANTS`
     - `FORWARD_DROP_OTHER_CHAIN` (warning)
   - Backups are visible only from the cloud side (`check-cloud`).

2. **`install --apply`**
   - **Setup:**
     - Re-runs preflight and stops on any block.
     - Records a root-only (0700) snapshot in `/var/lib/latchlane/` of the sha256 of the ruleset excluding the latchlane table, plus the TCP listener set.
     - Installs `wireguard-tools` only if `dpkg -s` says it's missing, with `--no-install-recommends` and no upgrade.
   - **Files and user:**
     - Creates `latchlane-admin` with `useradd` and `passwd -l`, and an exact `authorized_keys`.
     - Stages and runs `visudo -cf` on the sudoers fragment.
     - Installs the wrapper, validator, `overlay.env`, and `/etc/wireguard` at 0700.
   - **Firewall table:**
     - Checks the table with `nft -c -f`.
     - Runs `enable --now latchlane-nft`.
     - Writes the sysctl file and applies it with `sysctl -p` on that file only.
     - Adds the wg-quick drop-in and runs `daemon-reload`.
     - Does not start wg0.
   - **Post-checks:**
     - The non-latchlane ruleset hash is unchanged.
     - The listener set is unchanged.
     - The container count is unchanged.
   - **Never:** flushes the ruleset or restarts or reloads `nftables.service`.
   - **Optional, separately approved `--docker-user-forward`.** Use it only if preflight saw `FORWARD_DROP_OTHER_CHAIN`, meaning Docker's `ip filter FORWARD` is at policy drop. That would silently drop wg0→wg0 traffic between peers, so Deck→Spark wouldn't work. The flag installs `latchlane-docker-forward.service` (`After=`/`PartOf=docker.service`), which runs an idempotent `iptables -C … || iptables -I DOCKER-USER -i wg0 -o wg0 -s OVERLAY -d OVERLAY -j ACCEPT`. This is the only write outside the latchlane table, it uses Docker's documented extension point, and `remove` deletes it with `-D`.

3. **`harden-ssh --deploy-user U1 --deploy-user U2 --apply`** refuses unless all of these hold:
   - the invoking `SUDO_USER` is a non-root owner account with key login
   - each deploy user exists, is not root, and has keys plus a recent accepted public-key login. The runbook has the operator trigger both site deploys first.
   - no accepted root public-key login in 30 days, unless `--accept-root-login-loss`
   - a `sshd -t` check against the staged drop-in passes

   It then installs `00-latchlane.conf` (first match wins over `50-cloud-init.conf`), checks `sshd -T`, and runs `try-reload-or-restart ssh.service`. Operator rule: keep the original session open, then confirm new sessions for the owner, `latchlane-admin` and both deploy users before closing it.

4. **`verify`** (read-only) checks:
   - the table listing matches the listing captured at install
   - the unit and wg0 state
   - nothing in userspace is listening on 51820
   - the other-tables hash matches the snapshot
   - the `sshd -T` values
   - `latchlane-admin`'s password is locked (`passwd -S` shows `L`)
   - `sudo -l -U latchlane-admin` equals the alias

5. **`remove --apply [--remove-user]`** takes wg0 down, stops `latchlane-nft` (which deletes only our table), removes the files, sudoers and SSH drop-in, and leaves the live `ip_forward` value alone.

**Docs:** `docs/solo-quickstart.md` replaces `sudo -n true` with `sudo -n /usr/local/sbin/latchlane-wg status`. Hub config transfer streams over stdin, so no hub key is ever stored in a home directory: `ssh latchlane-admin@$HUB_SSH sudo -n /usr/local/sbin/latchlane-wg install < "$STATE_DIR/rendered/wg0.conf"`.

**`internal/e2e`:** move to the new path and add a gated `TestNamespaceCoexistence`. In the hub namespace it loads a foreign `ip filter` table (forward policy drop, plus an accept for an unrelated veth pair) next to the latchlane table, then asserts:
- the unrelated veth forwarding still works
- wg0→wg0 is blocked by the foreign drop until the DOCKER-USER-style accept is added
- wg0→veth is dropped
- reloading latchlane leaves the foreign table's hash unchanged
- TCP 22 on wg0 is dropped

### Package 3: Linux peers, docs and skill
New `docs/existing-droplet.md` (the runbook), new `docs/linux-peers.md`, a new `infra/digitalocean/README.md` section, and skill updates (`SKILL.md`, new `references/linux-peers.md`, plus `digitalocean.md` and `interview.md`). The interview gains questions about target mode, ID placeholders, deploy users and the gates.

**Overlay:** `ll init --overlay-cidr 10.77.0.0/24` is a deployment value; the repo default `10.231.77.0/24` doesn't change. Keys come from `ll peer add spark` / `deck`, then `ll render peer <name> --endpoint "$ENDPOINT"`. No QR codes.

**Spark** (separate gates: approval to install the package, then approval to enable):
```sh
scp -p "$STATE_DIR/rendered/peers/spark.conf" "$SPARK_SSH":   # 0600 preserved
# on Spark, after Matt approves:  modinfo wireguard && sudo apt-get install --no-install-recommends wireguard-tools
sudo install -o root -g root -m 0600 <PRIVATE_PATH> /etc/wireguard/wg0.conf && rm <PRIVATE_PATH>
sudo systemctl enable --now wg-quick@wg0
```
- Keepalive 25 is already in `wgconfig.Peer`.
- There is no home forwarding by construction: the hub's AllowedIPs entries are /32s, and the hub's forward chain requires `daddr` to be in the overlay.
- The docs add a check that `ip route get <IP_OR_RANGE>` does not go over wg0.

**Steam Deck** (separate access gate; no pacman, no root writes, no sudo password):
```sh
# copy deck.conf as latchlane.conf (filename => connection/interface name, ≤15 chars)
nmcli connection import type wireguard file <PRIVATE_PATH>
nmcli connection modify latchlane connection.autoconnect no
nmcli connection down latchlane 2>/dev/null || true; rm <PRIVATE_PATH>
nmcli connection up latchlane      # manual activation only
```
- **Unverified:** whether the import activates the profile immediately, whether polkit lets the desktop user modify system connections, and whether the profile survives SteamOS updates. These are live acceptance gaps.

**Verification** (redacted, nothing secret):
- **Handshake:** on Spark, `sudo wg show wg0 latest-handshakes`. On the hub, `sudo -n latchlane-wg show`. NetworkManager reports Deck-side state.
- **Routing:** `ip route get 10.77.0.1` → wg0. `ip route get <IP_OR_RANGE>` → LAN. A CGNAT `100.64/10` address → the tailscale interface while it still coexists.
- **No default route or DNS:** `nmcli -f ipv4.dns,ipv4.never-default connection show latchlane`, and check that `ip route` has no default via the tunnel.
- **MTU:** `ping -M do -s 1392 -c3 10.77.0.1` succeeds and `-s 1393` fails, given wg0 MTU 1420. That MTU is wg-quick's automatic value and is **unverified on the Deck**, so read `ip link`.
- **Latency:** `ping -c50 -i0.2 10.77.0.1` summary.
- **Live Spark small call:** from the hub (as `latchlane-admin`), and later from the Deck outside home on a hotspot, call a non-secret health endpoint on Spark's overlay address.

## Data and control flow
1. **Operator, read-only:**
   - `doctl compute droplet get $EXISTING_DROPLET_ID -o json` and `doctl compute firewall list -o json` (saved under `$STATE_DIR`)
   - `ll infra check-cloud …`
   - Only if UDP 51820 is reported missing, and only with Matt's approval: `doctl compute firewall add-rules $EXISTING_FIREWALL_ID --inbound-rules "protocol:udp,ports:51820,address:<IP_OR_RANGE>"`
2. `ll infra prepare --target existing …` → `iac/inputs.tfvars.json`. An IaC plan should show **0 to add/change/destroy**. Applying it, which only records outputs, still waits for Matt.
3. `ll infra host-script` → owner runs `scp` of the script, then `ssh -t $HUB_SSH sudo bash <tmp>/latchlane-host.sh preflight`.
4. After approval: `install --apply`. Then the site deploy proof, then `harden-ssh --apply`.
5. `ll render hub` → wrapper `install` → `up`.
6. Spark gates.
7. Deck gates.
8. Removing the Tailscale seats is a later, separate step.

## Ordered work units
| # | Pkg | Unit | Depends on |
|---|---|---|---|
| 1 | 1 | hubinputs fields, Defaults, Validate, CLI flags, unit tests (including the null `extra_tags` regression) | — |
| 2 | 1 | `internal/cloudcheck` and `infra check-cloud` with API and doctl fixtures | — |
| 3 | 1 | Terraform count gating, data sources, postconditions, extra tags, tftest runs, `existing-responses.json` (confirm the provider schema first) | 1 |
| 4 | 1 | Pulumi `deployExisting`, extra tags, mocks and invoke recording, parity changes (`count`, data parity) | 1, 2, 3 |
| 5 | 1 | Existing-firewall runbook and ownership tradeoff, README existing mode | 2 |
| 6 | 2 | Move template to `hostassets`; new nft, units, wrapper, validator, staged sudoers; Terraform path; parity re-green | 4 |
| 7 | 2 | Validator tests: Go runs `awk -f` (mawk and gawk if present) on `wgconfig.Hub` output plus about 15 hostile mutations; `sh -n` and shellcheck (if installed) on the wrapper | 6 |
| 8 | 2 | `HostScript` generator, phase template, `infra host-script`; tests for determinism, payload byte-equality with `write_files`, `bash -n`, and a privacy scan (no IPv4 outside overlay or documentation ranges) | 6 |
| 9 | 2 | e2e coexistence test; existing handshake test on the new path | 6 |
| 10 | 2 | Quickstart updates (sudo wrapper, stdin transfer) | 6 |
| 11 | 3 | Linux peers doc, existing-droplet runbook, skill and references | 5, 8 |
| 12 | 3 | Live acceptance checklist with gate IDs (documentation only; nothing executed) | 11 |

## Error handling and recovery
| Area | Failure | What happens | Recovery |
|---|---|---|---|
| IaC | Wrong ID, firewall not attached, UDP rule missing, deny rule present | Plan or preview fails before any registration | Operator fixes inputs, or uses the additive rule step |
| IaC | Same state flipped between new and existing | Plan shows destroys | Docs require a separate working copy/stack per target; plan review gate |
| IaC | New-mode cloud-init changes force replacement of any droplet already deployed in new mode | Plan shows replacement | No users today; still needs approval |
| Host | Install fails partway | Each step compares before writing and is re-runnable; sudoers is only activated after `visudo` | Re-run `install`, or `remove` |
| Host | Ruleset hash changed outside our table | Install exits non-zero and reports it | Investigate before continuing; our table is removable with `systemctl stop latchlane-nft` |
| Host | SSH lockout | Original session kept open | Delete `00-latchlane.conf` and reload; DigitalOcean console as last resort |
| Host | Bad `wg0.conf` | Wrapper rejects it; `.prev` kept | `latchlane-wg rollback` |
| Host | `nftables.service` with `flush ruleset` restarted by someone else | Our table and Docker's both vanish | `verify` catches it; `systemctl restart latchlane-nft` (wg0 is bound to it) |
| Peers | Deck config file left on disk | Docs delete it right after import | NetworkManager stores the key root-only |

## Acceptance checks and exact verification commands
All of these run offline; no gated live step runs during implementation.
```sh
env -u CLAUDE_CODE_OAUTH_TOKEN gofmt -l .                       # empty
env -u CLAUDE_CODE_OAUTH_TOKEN go vet ./...
env -u CLAUDE_CODE_OAUTH_TOKEN golangci-lint run
env -u CLAUDE_CODE_OAUTH_TOKEN go test -race ./...
env -u CLAUDE_CODE_OAUTH_TOKEN bash infra/digitalocean/verify-offline.sh   # fmt/init/validate/test + LATCHLANE_TERRAFORM_PARITY=1
env -u CLAUDE_CODE_OAUTH_TOKEN go test -count=1 -run 'TestValidator|TestHostScript|TestCheckCloud|TestDeployFixtures' ./internal/... ./infra/...
sudo env -u CLAUDE_CODE_OAUTH_TOKEN LATCHLANE_WG_INTEGRATION=1 go test -count=1 -run 'TestNamespace' ./internal/e2e/
terraform -chdir=infra/digitalocean/terraform providers schema -json | python3 -I -c 'import json,sys;s=json.load(sys.stdin);print(sorted(s["provider_schemas"]["registry.terraform.io/digitalocean/digitalocean"]["data_source_schemas"]["digitalocean_firewall"]["block"].get("block_types",{})))'
git status --short                                               # no generated binaries or state
```
Acceptance criteria:
- Existing-mode parity runs show 0 managed resources in both tools.
- The invoke sets match the gated Terraform data blocks.
- All five outputs match.
- Failure fixtures fail in both tools.
- `extra_tags` appears only on new droplets, and existing mode rejects it.
- `backups=false`, region and size are unchanged for new droplets.
- The validator accepts exactly the renderer's output.
- The generated script's payloads equal the cloud-init payloads.
- The e2e test proves foreign tables are preserved and forwarding stays wg0-scoped.

## Tradeoff
- **Generated script instead of a config-management tool:** no new host dependencies, and one source of truth shared with cloud-init. The cost is about 300 lines of bash plus awk that need careful tests.
- **Shell wrapper instead of a compiled Go helper:** no binary has to be shipped to the host. The cost is a stricter allowlist grammar in place of a real parser.

## Rejected credible alternative
I rejected importing the existing droplet and firewall into IaC ownership with `ignore_changes`/`protect`, or attaching a dedicated latchlane firewall by tag. Either would make latchlane able to re-apply, remove or reorder rules, it would change which firewalls select the droplet by tag, and it would produce plan noise from unknown fields. The brief also forbids it. The price of rejecting it is that drift can only be detected (plan postconditions plus `check-cloud`), never repaired.

## Uncertainties that would change the recommendation
1. **Docker FORWARD policy drop.** If Docker's `ip filter FORWARD` is at drop and Matt rejects the DOCKER-USER rule, Deck↔Spark forwarding through the hub cannot work. Alternatives would be Docker's `ip-forward-no-drop` option (**unverified** version support) or a future wg0-only proxy on the hub.
2. **Legacy iptables or ufw.** If preflight finds legacy rules or ufw dropping input, the nft-only reasoning doesn't hold, and opening UDP on the host becomes a separate gated change.
3. **Terraform data-source schema.** If the `digitalocean_firewall` data source in 2.109.0 lacks the rule/droplet attributes, or `expect_failures` won't accept data sources, the coverage checks move to `check-cloud` plus output preconditions.
4. **Firewall deny rules.** If DigitalOcean firewalls really support deny actions (the `Action` field), the logic that treats multiple firewalls as a union of allows needs rework. For now it fails closed.
5. **Root-only deployment or bootstrap.** If either site deploys as root, or the owner's only privileged login is root, SSH hardening stays blocked until that is migrated.
6. **Port 443 already bound.** If a web server binds `<IP_OR_RANGE>:443`, future host Caddy on wg0 needs a different TCP port. That's a one-element change to the `wg_tcp` set.
7. **Other unverified behaviour:** whether Ubuntu's `wg-quick@.service` has an `ExecReload`, which `sync` depends on; what `nmcli import` does on activation; and how NetworkManager profiles persist across SteamOS updates.

**Gates:** every apply, droplet or host mutation, firewall rule addition, Spark package install and Deck access waits for Matt via the infra owner. Merging foundation PR #1 is a future integration gate.

I did not edit, push, open a PR or provision anything. All IPs above are overlay, LAN, CGNAT or documentation ranges, and real identifiers appear only as `$EXISTING_DROPLET_ID`, `$EXISTING_FIREWALL_ID`, `$HUB_SSH`, `$SPARK_SSH`, `$DECK_SSH` and `$STATE_DIR`.
