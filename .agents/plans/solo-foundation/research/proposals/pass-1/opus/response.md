# Latchlane solo foundation: design proposal

## 1. Central idea

The admin machine owns every WireGuard secret, and the IaC never sees one.

- A single protected **state directory** outside any checkout holds the network definition, all keys and the peer ledger.
- The CLI is a deterministic renderer over that state.
- Both IaC paths (Pulumi Go and Terraform) provision only a hardened, WireGuard-ready droplet from **one static, byte-identical cloud-init file**. No hub key, no peer list and no templating go into it.
- The hub's `wg0.conf` reaches the droplet out of band through one justified helper, `latchlane hub sync`. It streams the rendered config over the operator's own `ssh` on stdin.
- Parity between the two IaC paths is enforced mechanically. Both are tested against one checked-in contract: a resources/inputs/outputs manifest, shared validation cases and the cloud-init bytes. Drift on either side fails CI.

Several useful properties follow from this split:

- IaC state is low-sensitivity.
- Adding or removing a peer never touches IaC and never replaces the droplet.
- If the droplet is replaced, the hub identity survives, because the hub key lives on the admin machine. The operator re-runs `hub import` and `hub sync` and existing peers keep working, once their endpoint is updated.

## 2. Network decisions

### Overlay default: `10.67.29.0/24`

- Hub is `10.67.29.1`. Peers are allocated from `.2` upward.
- Configurable with `--overlay`.
- Prefix must be between /16 and /28.

Why this range:

- **10/8 over the other RFC1918 blocks.**
  - `192.168/16` is the dominant home-LAN block. Docker's default address pools also carve `192.168.0.0/16` into /20s (assumption, from Docker's documented defaults).
  - `172.16/12` is Docker's bridge and pool space (`172.17–172.31`).
  - 10/8 is the largest block and the least crowded at a random /24.
- **Avoids known 10/8 users:**
  - `10.0.0/24` and `10.0.1/24`: the LANs named in the brief.
  - `10.42/16` and `10.43/16`: k3s.
  - `10.96/12`: the kubeadm service default.
  - `10.244–10.246`: DOKS-reserved (assumption).
  - Popular WireGuard-installer defaults (assumption): `10.8.0/24` (wg-easy/OpenVPN), `10.6.0/24` (PiVPN), `10.13.13/24` (linuxserver).
  - `10.211.55/24`: Parallels.
- **DO VPC.** DO default VPC ranges are region-specific and sit inside 10/8, so a static guarantee is impossible (evidence gap). Both IaC paths therefore **reject overlap with the region's default VPC `ip_range`**, looked up via a data source or invoke. An overlap would break routing on the hub itself.
- **Rejected: benchmarking space `198.18.0.0/15`.**
  - RFC 2544/5735 reserve it for device benchmarking, not private addressing, and many filters treat it as a bogon.
  - Proxy and VPN apps on phones commonly use it for fake-IP DNS (assumption). That collides exactly where we need coexistence.
- **Rejected: `100.64.0.0/10`, including NetBird's `100.83/16`.**
  - It is CGNAT space. Phones on cellular can receive addresses from it.
  - NetBird and Tailscale use it, and birbhomes runs NetBird alongside (netbird-plan.md:27).

Rules for overlay validation:

- **Hard reject** anything not inside RFC1918. This covers 100.64/10, 198.18/15 and public space.
- **Warn** (no failure) on two cases:
  - Overlap with the known-conflict table above.
  - Overlap with any local interface address, checked via `net.InterfaceAddrs()`.

### Mobile coexistence

- Peer configs are **split tunnel**: `AllowedIPs = <overlay CIDR>` only.
- There is no `DNS =` line and no default route. Full tunnel and DNS are out of scope.
- Wi-Fi LAN and cellular traffic are untouched unless the LAN uses the same /24, which is why the default is unusual.
- iOS and Android allow only one active VPN at a time. NetBird and the WireGuard app cannot both be connected on the phone; the user toggles between them.
- Non-overlap still matters for desktops that run both, and for CGNAT cellular addresses.

### IPv6

- The overlay is IPv4-only, and the droplet is created with `ipv6 = false`.
- The endpoint is an IPv4 literal. On IPv6-only cellular with NAT64/464XLAT, the official WireGuard apps synthesize a reachable address (assumption; checked manually during phone acceptance).
- A dual-stack overlay or endpoint is a future item and is not built.

### Topology

- Hub and spoke over the public DO IPv4 endpoint, `UDP 51820`.
- `PersistentKeepalive = 25` on every peer.
- Peer-to-peer traffic routes through the hub.
- No relay, STUN or NAT traversal.

## 3. Data and state ownership

| Owner | Data | Location / protection |
|---|---|---|
| CLI state dir | `state.json` (non-secret ledger), `keys/hub.key`, `keys/peers/<name>.key`, `state.lock`, `state.json.bak` | Default `os.UserConfigDir()/latchlane`. Override with `--state-dir` / `LATCHLANE_STATE_DIR`. Dirs 0700, files 0600, refused if inside any checkout. |
| CLI state dir, `iac/` subtree | `terraform/inputs.tfvars.json`, `terraform/terraform.tfstate`, `pulumi/backend/`, `pulumi/Pulumi.solo.yaml` | Same tree and same protections. Contains no WireGuard secrets. |
| Repo `contract/` | `cloud-init.yaml`, `parity.json`, `validation-cases.json`, Go validators | Checked in. The single source for both IaC paths and the CLI's overlay rules. |
| Droplet | `/etc/wireguard/wg0.conf` (0600, root) | Written only by `hub sync`. |
| Phone | Its own private key | Imported via QR. Optionally deleted from the admin machine afterwards. |

The DO token comes only from the `DIGITALOCEAN_TOKEN` env var and is never written by Latchlane. The Pulumi passphrase comes from `PULUMI_CONFIG_PASSPHRASE_FILE` (0600, in the state tree) or an interactive prompt.

### Schema (`state.json`, `schema_version: 1`)

Strict decoding with `DisallowUnknownFields`. Any other version is refused with `state_version_unsupported`; there are no migrations.

```json
{
  "schema_version": 1,
  "interview": {"tier": "solo", "iac": "terraform", "status": "active", "recorded_at": "…"},
  "network": {"overlay_cidr": "10.67.29.0/24"},
  "hub": {"address": "10.67.29.1", "public_key": "…", "endpoint": "203.0.113.7:51820", "ssh_target": "root@203.0.113.7", "droplet_id": "…"},
  "peers": [{"name": "phone", "address": "10.67.29.2", "public_key": "…", "private_key_held": true, "created_at": "…"}]
}
```

Field rules:

- `tier` is one of `solo|family|team|company`.
- For non-solo tiers, `status` is `"recorded_only"`, `network` and `hub` are absent, and no keys are generated.
- `iac` is `terraform|pulumi`, default **terraform**.
- The listen port (51820) and keepalive (25) are constants, not state.

## 4. Module boundaries and proposed files

The only existing change point is `README.md`. Everything else below is new.

```
go.mod                         module github.com/operatorworks/latchlane (go directive 1.27.0; see gaps)
cmd/latchlane/main.go
contract/                      package contract (importable by both modules)
  cloud-init.yaml              static, embedded via //go:embed
  parity.json                  resources / inputs (+defaults) / outputs / cloud-init path+sha256
  validation-cases.json        shared input cases → accept | reject(code)
  contract.go                  CloudInit []byte, Manifest, ValidateOverlay, ValidateAdminCIDR,
                               ValidateSSHPublicKey, HubAddress(prefix)
internal/wgkey/                Private (redacting), Public, Generate (wgctrl/wgtypes)
internal/state/                File types, Store (perms, checkout guard, flock, atomic save, .bak)
internal/overlay/              Allocator, KnownConflicts table, LocalOverlaps
internal/render/               HubConfig/PeerConfig (text/template) → render.Secret; testdata/*.golden
internal/qr/                   Encode → module matrix; half-block terminal renderer; Bubble Tea model
internal/hubsync/              Runner interface (exec seam) over system `ssh`
internal/iacio/                parse `terraform output -json` / `pulumi stack output --json`; emit inputs
internal/cli/                  cobra commands, JSON envelope, exit codes, TTY policy, Huh forms, Lip Gloss
internal/e2e/netns_test.go     //go:build netns
infra/terraform/               versions.tf, variables.tf, main.tf, outputs.tf, .terraform-version,
                               .terraform.lock.hcl, README.md,
                               tests/plan.tftest.hcl, tests/validation.tftest.hcl (generated)
infra/pulumi/                  go.mod (module …/infra/pulumi; replace github.com/operatorworks/latchlane => ../..),
                               Pulumi.yaml (runtime: go), main.go, main_test.go, README.md,
                               parity/parity_test.go, cmd/gen-tftest/main.go
.agents/skills/latchlane-setup/SKILL.md
.agents/skills/latchlane-setup/references/interview.md
docs/solo-quickstart.md, docs/connect-phone-to-crew.md
.github/workflows/ci.yml, .golangci.yml, .gitignore
```

Why the module split:

- Pulumi stays in its own module, as birbhomes does (`infra/go.mod`, `Pulumi.yaml`). This keeps the CLI's dependency graph free of the Pulumi SDK and HCL.
- `contract` is non-internal, so Pulumi imports the exact same validators and cloud-init bytes the CLI uses.
- Go `embed` cannot reach `../..`, which is why the cloud-init lives in an importable package and Pulumi imports it rather than reading the file.

### Key types and interfaces

```go
// internal/wgkey
type Private struct{ k [32]byte }       // String/GoString/Format → "[redacted]";
func (Private) MarshalJSON() ([]byte, error) // always errors (also MarshalText)
func (p Private) Reveal() string        // only render/ and state/ call this
func (p Private) Public() Public
type Public [32]byte                    // base64 text marshal

// internal/state
type Store struct{ dir string }
func Open(dir string, create bool) (*Store, error)   // perms + owner + checkout guard
func (*Store) Lock() (unlock func() error, err error) // flock(state.lock)
func (*Store) Load() (*File, error)
func (*Store) Save(*File) error   // temp(O_EXCL,0600)+fsync → link old→.bak → rename → fsync dir
func (*Store) WritePrivate(id string, k wgkey.Private) error
func (*Store) ReadPrivate(id string) (wgkey.Private, error)
func (*Store) DeletePrivate(id string) error

// internal/overlay
func Allocate(prefix netip.Prefix, used []netip.Addr) (netip.Addr, error) // lowest free; skips net, bcast, hub
func Reserve(prefix netip.Prefix, used []netip.Addr, want netip.Addr) error
func LocalOverlaps(prefix netip.Prefix, addrs []net.Addr) []Warning      // pure; caller injects addrs

// internal/render
type Secret struct{ b []byte } // redacting; Bytes() only for file write / QR
func Hub(f *state.File, hubKey wgkey.Private) (Secret, error)
func Peer(f *state.File, name string, k wgkey.Private) (Secret, error) // err endpoint_unset

// internal/hubsync
type Runner interface{ Run(ctx context.Context, argv []string, stdin io.Reader) (stdout, stderr []byte, err error) }
```

Checkout guard: resolve the absolute path and refuse if any ancestor contains `.git` (file or directory) or `.jj`. This intentionally rejects the default when `$HOME` is itself a dotfiles repo; the error message suggests `--state-dir`.

## 5. CLI surface and control flow

### Global flags and conventions

- Global flags: `--json`, `--state-dir`, `--non-interactive`, `--yes`.
- Huh forms appear only when stdin and stdout are TTYs, `--json` is unset and required values are missing. Otherwise a missing value is a usage error (exit 2).
- JSON envelope:
  `{"schema":"latchlane.cli/v1","ok":bool,"command":"peer add","data":{…},"warnings":[{"code","message"}],"error":{"code","message"}}`
- Private keys are unrepresentable in JSON by type.
- Exit codes:

  | Code | Meaning |
  |---|---|
  | 0 | OK |
  | 2 | Usage |
  | 3 | Validation |
  | 4 | State / permissions |
  | 5 | Conflict |
  | 6 | Remote (ssh) |
  | 1 | Other |

### Commands

| Command | Behavior |
|---|---|
| `init [--tier solo\|family\|team\|company] [--iac terraform\|pulumi] [--overlay CIDR]` | Interview. For a non-solo tier: write `recorded_only` and stop, with message "recorded; only solo is implemented". For solo: generate the hub key, write state, print overlap warnings. |
| `peer add NAME [--address IP]` | Name must match `^[a-z0-9][a-z0-9-]{0,31}$`. Lock, allocate, generate key, `WritePrivate`, then `Save`. |
| `peer remove NAME [--yes]` | `Save` without the peer, then `DeletePrivate`. Reminds the operator to `hub sync`. |
| `peer list` | Name, address, public key, whether the private key is still held. |
| `peer qr NAME [--delete-private-key]` | See §6. |
| `render hub\|peer NAME --out PATH` | 0600, `O_EXCL` (`--force` to replace), checkout guard. `--out -` is allowed only when stdout is **not** a TTY. |
| `render iac [--iac …] --region R --admin-cidr C --ssh-public-key-file F [--enable-alerts --alert-email E]` | Writes the inputs file into `iac/` and prints the exact plan/apply commands. **Never runs them.** |
| `hub import --iac terraform\|pulumi` (outputs JSON on stdin) | Sets endpoint, SSH target and droplet ID. Fails with `overlay_mismatch` if `overlay_hub_address` differs from state. |
| `hub sync [--dry-run] [--yes]` | See below. |
| `doctor` | Checks perms and owner, orphan or missing key files, `.bak` presence, endpoint set, local and known overlaps. `--fix` removes orphans only after confirmation. |

How `hub sync` works:

1. Renders `wg0.conf` in memory.
2. Runs `ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new <target> '<fixed script>'` with the config on stdin.
3. The fixed script: `umask 077; install -d -m 0700 /etc/wireguard; cat > wg0.conf.new; mv` it into place; then `wg syncconf wg0 <(wg-quick strip wg0)` if `wg-quick@wg0` is active, else `systemctl enable --now wg-quick@wg0`.

The secret never appears in argv, and the remote script is a constant.

Why the three helpers are justified:

- `hub import` closes the IaC→CLI loop with a cross-check.
- `hub sync` is the only path for the hub key, by design.
- `doctor` is the recovery tool.

### Operator flow

`init` → `render iac` → *(explicit authorization)* → `terraform apply` or `pulumi up` → `… output -json | latchlane hub import` → `peer add phone` → `hub sync` → `peer qr phone`.

### Rendered configs

Hub:

```
[Interface] Address = 10.67.29.1/24, ListenPort = 51820, PrivateKey
[Peer]      per peer: PublicKey, AllowedIPs = 10.67.29.N/32
```

Peer:

```
[Interface] PrivateKey, Address = 10.67.29.N/32
[Peer]      PublicKey = hub, Endpoint = IP:51820, AllowedIPs = 10.67.29.0/24, PersistentKeepalive = 25
```

## 6. QR handoff and leak protection

`peer qr`:

- Requires stdin and stdout to be TTYs, `--json` unset and `CI` unset. Otherwise it fails with `tty_required` and points to `render peer --out`.
- Warns, and requires confirmation, when `TMUX`, `STY` or `ASCIINEMA_REC` is set or `TERM` starts with `screen`. These indicate multiplexer or recording risk.
- Renders the config in memory and encodes it with a QR library at error-correction level M (library choice at implementation; `skip2/go-qrcode` or `rsc.io/qr`).
- Draws the QR with half-block characters inside a Bubble Tea program using `tea.WithAltScreen()`, so the code never enters the primary screen or its scrollback. If the terminal is too small, it shows a resize prompt instead of a truncated code.

After the scan:

- On keypress it leaves the alt screen and emits `ESC[3J` (clear scrollback, xterm-compatible).
- It prints cleanup guidance:
  - Clear the terminal's own scrollback (for example Cmd-K).
  - Don't screenshot the QR.
  - Terminal session logging can still capture output.
- It then asks: "Imported into the WireGuard app? Delete this phone's private key from this machine? [Y/n]". Non-interactive equivalent: `--delete-private-key`.
- After deletion, `private_key_held=false`. Re-issuing the phone config means `peer remove` + `peer add`.

No code path logs a `render.Secret` or a `wgkey.Private`; the redacting `String` and `Format` methods enforce this.

The skill must tell the human to run `peer qr` in their own terminal. The agent never runs it, because the agent's transcript is a log.

## 7. Hub host: cloud-init, wg0, forwarding, firewall

`contract/cloud-init.yaml` is static: no template variables, so both IaC paths ship identical bytes.

- **Packages:** `package_update`, packages `wireguard-tools`, `nftables`, `unattended-upgrades`.
- **`write_files`:**
  - `/etc/sysctl.d/99-latchlane.conf`: `net.ipv4.ip_forward = 1`.
  - `/etc/ssh/sshd_config.d/10-latchlane.conf`: `PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `PermitRootLogin prohibit-password`.
  - `/etc/apt/apt.conf.d/20auto-upgrades`: daily update and unattended-upgrade.
  - `/etc/nftables.conf`, shown below.
- **`runcmd`:** `sysctl --system`, `ufw disable || true`, `systemctl enable --now nftables`, `systemctl reload ssh`, `install -d -m 0700 /etc/wireguard`.
- `wg-quick@wg0` is started by the first `hub sync`, not by cloud-init.

```
table inet latchlane {
  chain input   { type filter hook input priority 0; policy drop;
    ct state established,related accept; ct state invalid drop; iif lo accept
    meta l4proto { icmp, ipv6-icmp } accept
    udp dport 51820 accept; tcp dport 22 accept }
  chain forward { type filter hook forward priority 0; policy drop;
    ct state established,related accept
    iifname "wg0" oifname "wg0" accept }        # peer↔peer via hub; no NAT, no egress
  chain output  { type filter hook output priority 0; policy accept; }
}
```

How the layers divide the work:

- The forward rule is overlay-agnostic. WireGuard's cryptokey routing already pins each peer's source address to its /32, which is why the cloud-init needs no overlay variable.
- Source restriction for SSH is done by the DO cloud firewall (admin CIDR). The host firewall is default-deny for everything else.

## 8. IaC parity

### Inputs

Identical names in Terraform variables and Pulumi config keys, listed in `parity.json`:

| Input | Default | Validation |
|---|---|---|
| `region` | required | — |
| `admin_cidr` | required | IPv4, canonical, prefix /16–/32, not RFC1918, CGNAT, loopback or `0.0.0.0/0` |
| `ssh_public_key` | required | **ed25519 only**. Exact form `^ssh-ed25519 AAAAC3NzaC1lZDI1NTE5[A-Za-z0-9+/]{48}( .*)?$`. Pulumi additionally runs `ssh.ParseAuthorizedKey` + `Type()=="ssh-ed25519"`, which accepts the same set, so the two paths have identical acceptance. |
| `overlay_cidr` | `10.67.29.0/24` | RFC1918 containment and /16–/28 checked via octet arithmetic in HCL locals and `netip` in Go; plus no overlap with the region default VPC `ip_range` |
| `size` | `s-1vcpu-1gb` | Must be available in region |
| `max_monthly_usd` | 6 | `price_monthly <= max_monthly_usd` |
| `image` | `ubuntu-24-04-x64` | Slug is an evidence gap |
| `name` | `latchlane-hub` | — |
| `enable_monitor_alerts` | false | — |
| `alert_email` | — | Required iff alerts are enabled |

- Size and price follow the birbhomes pattern (`infra/main.go:57–80`): query sizes for the region and check availability and price **before** any resource is created.
- In Terraform these are `lifecycle.precondition`s fed by `data "digitalocean_sizes"` and `data "digitalocean_vpc"`.
- In Pulumi, `GetSizes` and `LookupVpc` run first and return an error before any `New*` call.

### Resources

Created in the same order in both paths (birbhomes `:82–127`):

1. `digitalocean_ssh_key`
2. `digitalocean_tag` (`latchlane-solo-hub`)
3. `digitalocean_firewall`, applied by tag:
   - inbound UDP 51820 from `0.0.0.0/0`
   - inbound TCP 22 from `admin_cidr`
   - outbound TCP, UDP and ICMP to `0.0.0.0/0` and `::/0`
4. `digitalocean_droplet` with `ipv6=false`, `monitoring=true`, the tag, the SSH key and `user_data = contract cloud-init`
5. Optional `digitalocean_monitor_alert` ×2 (CPU and disk > 90% for 5m)

### Outputs

Identical names in both paths: `hub_ipv4`, `endpoint` (`ip:51820`), `droplet_id`, `firewall_id`, `overlay_hub_address` (`cidrhost(overlay,1)` / `contract.HubAddress`).

### State

| Path | Backend | Secrets |
|---|---|---|
| Terraform | `backend "local" {}` with partial config: `terraform init -backend-config=path=<state-dir>/iac/terraform/terraform.tfstate` | Pins Terraform 1.17.3 and provider 2.109.0, as crew `versions.tf:1–9` does. Committed multi-platform lock file. |
| Pulumi | `pulumi login file://<state-dir>/iac/pulumi/backend` | Passphrase secrets provider. `pulumi preview/up --config-file <state-dir>/iac/pulumi/Pulumi.solo.yaml`, so stack config stays out of the checkout. |

`.gitignore` adds `*.tfstate*`, `.terraform/` and `Pulumi.*.yaml` as a second layer of protection.

### Parity enforcement

All of this lives in `infra/pulumi/parity/parity_test.go` plus `cmd/gen-tftest`:

- **Terraform surface.** Parse `infra/terraform/*.tf` with `hashicorp/hcl/v2`. Variable names and defaults, output names and resource types must equal `parity.json`. The droplet `user_data` must be exactly `file("${path.module}/../../contract/cloud-init.yaml")`.
- **Pulumi surface.** `main_test.go` records the mock-registered resource types, the config keys read and the exports, and asserts them equal to `parity.json`. It also asserts that droplet `userData` equals `contract.CloudInit` bytes.
- **Cloud-init integrity.** `sha256(contract/cloud-init.yaml)` must match the `parity.json` value, so an edit is a deliberate two-file change.
- **Validation parity.** `gen-tftest` generates `tests/validation.tftest.hcl` from `validation-cases.json`, with one `run` per case and `expect_failures` for rejects. `-check` mode fails if the committed file is stale. The Pulumi tests iterate the same JSON and assert the same accept/reject result, with zero resources registered on reject.
- **Docs.** The two infra READMEs must have identical H2 heading sequences.

## 9. Skill and docs

### `.agents/skills/latchlane-setup/SKILL.md`

YAML frontmatter: `name: latchlane-setup`, plus a `description`. This follows the birbhomes `netbird-onboard` frontmatter convention.

Guardrails:

- Use `--json` everywhere.
- Never `cat`, render to stdout, or read key files.
- Never run `peer qr`; hand it to the human.
- Never run apply or up without an explicit "yes, apply" from the user in the current turn, after showing the plan summary.
- Never look up the admin's public IP through an external service; ask the user for it.
- If the tier is not solo, record it and stop.

### `references/interview.md`

The interview proceeds in this order; each step states its default:

1. Tier (default solo; family, team and company are recorded only).
2. IaC (default terraform, chosen because the Terraform CLI is present and Pulumi's is not).
3. Region (no default).
4. Admin CIDR (no default).
5. ed25519 public key path.
6. Overlay (default shown, with overlap warnings).
7. Alerts (default off).
8. First peer name (default `phone`).

### Docs

- **`README.md`:** product summary, safety model, links.
- **`docs/solo-quickstart.md`:** the end-to-end flow in §5, with Terraform and Pulumi variants **side by side** (tabs or two columns) and the authorization step called out. Also documents cleanup and the fact that the state dir is the only copy of the keys.
- **`infra/terraform/README.md` and `infra/pulumi/README.md`:** parallel sections.

### `docs/connect-phone-to-crew.md`

Facts from the Crew app:

- Crew requires an HTTPS server address (`Endpoint.swift:7–17`; HTTP is allowed only for loopback fixtures).
- Invitations are valid for ten minutes (`CrewConnectionViews.swift:31,110`).

**Option A (recommended): an existing trusted hostname resolving to Crew's overlay address.**

1. Add the Crew host as a Latchlane peer (`peer add crew-host`, then `render peer crew-host --out …`). The operator installs that config.
2. Point the hostname's existing DNS at the Crew host's overlay address. DNS changes are made with the operator's existing tooling; Latchlane does not implement DNS.
3. Keep the existing publicly-trusted certificate, Caddy-fronted per `deploy/vm/README.md:196–200`. Caddy must accept connections on the wg interface.

Caveat: some resolvers and routers strip private-address answers (DNS rebinding protection).

**Option B: the unchanged public endpoint.** This works, but the doc states plainly that it **never uses the tunnel**, because phone `AllowedIPs` covers only the overlay. Success under option B proves nothing about Latchlane.

**Proving over-tunnel success** (applies to option A):

- With WireGuard off, the pairing URL must fail.
- With WireGuard on, it must succeed.
- The app's "latest handshake" and received byte count must move.
- `sudo wg show wg0` on the hub must show the phone's handshake.

**Ordering:** generate the ten-minute invitation only after the handshake is verified. NetBird must be off on the phone, since only one VPN can be active.

No Crew or OpenPane code changes.

## 10. Failure and recovery

| Failure | Recovery |
|---|---|
| Crash between key write and `Save` in `peer add` | Leaves an orphan key; `doctor` reports it and `--fix` removes it. |
| Crash during `peer remove` after `Save` | Same orphan handling. |
| Corrupt or partial `state.json` | Atomic rename makes this unlikely. `doctor` validates and names `state.json.bak`; restore is a manual, documented copy. |
| Concurrent CLI runs | Serialized by `flock`. |
| Loose permissions or wrong owner | Refused with `insecure_permissions` and the exact `chmod` hint. No silent fixing. |
| Droplet replaced | `hub import` with the new outputs, then `hub sync`. Peers need a new endpoint, which means a re-QR; if the private key was deleted, use remove + add. |
| Failed `hub sync` | Idempotent: the remote side writes `wg0.conf.new` and only then `mv`s it, so a broken transfer never replaces a good config. Re-run is safe. |
| Partial IaC apply | Standard re-plan and apply. Destroy commands are documented. |
| Lost admin machine | Rebuild from scratch. Backup automation is explicitly out of scope and the docs say so. |

There are no users and no flags (confirmed by Matt), so there is no compatibility or migration surface.

## 11. Tests and verification

### Root module

**Unit tests:**

- Overlay validation table: RFC1918 edges, 100.64/10, 100.83/16, 198.18/15, prefix bounds.
- Known-conflict and local-overlap warnings, with injected addresses.
- Allocator:
  - lowest-free order: `.2`, then `.3`
  - remove `.2` → next add reuses `.2`
  - explicit `--address` conflicts and hub reservation
  - /28 exhaustion → `overlay_exhausted`
- State:
  - 0700/0600 creation
  - looser mode is refused
  - a `.git` ancestor is refused
  - unknown version and unknown fields are refused
  - atomic save and `.bak`
  - lock contention
  - orphan detection
- Redaction: `json.Marshal(Private)` errors; `%v`/`%+v`/`%#v` are redacted.
- Render golden files (`internal/render/testdata/hub.golden`, `phone.golden`), using deterministic fake keys derived at test runtime from fixed seeds.
- QR: encode, decode roundtrip via a Go QR decoder (e.g. `gozxing`); a renderer golden for a short string; TTY refusal.
- `iacio`: Terraform and Pulumi output fixtures; overlay mismatch.
- `hubsync`: a fake `Runner` asserts the secret is absent from argv, present on stdin, and the script is constant.

**CLI end-to-end** via `rogpeppe/go-internal/testscript`:

- `init`, peer add/list/remove, render, `doctor`
- the family-tier stop
- `--json` envelopes and exit codes
- a scan asserting no stdout or stderr ever contains any key file's contents

**Optional netns handshake** (`internal/e2e/netns_test.go`, `//go:build netns`):

- Capability probe: root or `CAP_NET_ADMIN`, `ip` and `wg` present, kernel WireGuard. If any is missing, `t.Skip` with the reason, or fail when `LATCHLANE_REQUIRE_NETNS=1`.
- Setup: three namespaces (hub, phone, laptop) joined by veth, with rendered configs applied via `wg setconf` on `wg-quick strip` output and forwarding on in the hub namespace.
- Assertions: ping hub from both peers, ping phone↔laptop through the hub, and both handshakes present.

### `infra/pulumi`

- Mocks only, no Pulumi CLI, following birbhomes `main_test.go:18–45`.
- Covers: exact firewall rules, droplet attributes and `userData` bytes, alerts on and off, size-unavailable and over-budget rejection, VPC overlap rejection, outputs, shared validation cases, and the parity tests.

### `infra/terraform`

- `mock_provider "digitalocean"` with `override_data` for sizes and VPC, following crew `tests/installation.tftest.hcl:1–67`.
- `plan.tftest.hcl` covers resources, firewall, outputs and alert count.
- `validation.tftest.hcl` is generated from the shared cases.

### Commands (also the CI gates)

```sh
test -z "$(gofmt -l .)"
go vet ./... && go test -race ./... && golangci-lint run ./...
(cd infra/pulumi && go vet ./... && go test -race ./... && golangci-lint run ./... && go run ./cmd/gen-tftest -check)
terraform -chdir=infra/terraform fmt -check -recursive
terraform -chdir=infra/terraform init -backend=false
terraform -chdir=infra/terraform validate
terraform -chdir=infra/terraform test
sudo -E env "PATH=$PATH" LATCHLANE_REQUIRE_NETNS=1 go test -tags netns -run TestNamespaceHandshake ./internal/e2e/
```

### `.github/workflows/ci.yml`

- Workflow-level `permissions: contents: read`. Actions pinned by SHA.
- Jobs:
  - `go`: root module
  - `pulumi`: includes the parity check; this job's failure is the parity gate
  - `terraform`: uses `.terraform-version`
  - `netns`: installs `wireguard-tools` and runs the command above
- No job has DO credentials, and no test provisions anything live.

## 12. Implementation units (dependency order, one Codex session)

1. **Skeleton:** `go.mod`, `cmd/latchlane`, `.gitignore`, `.golangci.yml`, CI with the go job.
2. **`contract/`:** cloud-init, `parity.json`, `validation-cases.json`, validators + tests.
3. **`wgkey`, `state`:** perms, guard, lock, atomic save, recovery + tests.
4. **`overlay`:** allocator, conflicts, local overlap + tests.
5. **`render`** + golden tests.
6. **`cli`:** init (Huh interview, tier stop), peer add/remove/list, render, doctor, hub import, hub sync, JSON envelope + testscript.
7. **`qr`:** Bubble Tea alt-screen, cleanup, key deletion + tests.
8. **`infra/terraform`:** module, lock file, plan tests.
9. **`infra/pulumi`:** program, mocks.
10. **Parity:** checker, `gen-tftest`, generated validation tests, README heading check. Add the pulumi and terraform CI jobs.
11. **netns e2e** + CI job.
12. **Skill**, `interview.md`, README, quickstart, both infra READMEs, Crew doc.
13. Full gate run. After that, one review-gauntlet cycle (opus, sol, grok; `CLAUDE_CODE_OAUTH_TOKEN` unset). Op opens the PR; Matt reviews and merges.

**Definition of done:** every command in §11 passes, and the parity check is green.

## 13. User-visible acceptance checks

- `latchlane init --non-interactive --tier solo --iac terraform --json`:
  - creates a 0700 dir with 0600 files
  - JSON shows overlay `10.67.29.0/24`, hub `10.67.29.1` and the hub public key
  - no private key in the output
- `--state-dir` inside a git checkout exits 4 with `state_dir_in_checkout`.
- `--tier family` exits 0 with `status: recorded_only` and creates no keys. A subsequent `peer add` gives `tier_not_implemented`.
- `--overlay 100.83.0.0/16` and `--overlay 198.18.0.0/24` exit 3 with `overlay_not_private`. `--overlay 10.42.0.0/24` succeeds with a `known_conflict` warning.
- Allocation sequence: `peer add phone` → `.2`, `peer add laptop` → `.3`. Then `peer remove phone --yes` followed by `peer add tablet` gives `.2`.
- `latchlane peer qr phone | cat` exits with `tty_required`. `render peer phone --out -` on a TTY is refused.
- `hub import` with a mismatched `overlay_hub_address` gives `overlay_mismatch`.
- Before any apply, the skill shows the plan and waits for explicit authorization.
- **Manual and live checks:** not run in this session, since there is no DO or mobile evidence. Scan the QR in the official WireGuard app, confirm the handshake on the hub, confirm phone↔laptop ping, and run the Crew option A on/off test.

## 14. Rationale

**Why this approach fits.**

- It satisfies "keys generated on the admin machine" without leaking them into DO metadata or either IaC state.
- Static cloud-init makes cloud-init parity a byte comparison rather than a cross-engine template problem.
- One contract package gives the CLI, Pulumi and the generated Terraform tests a single source of validation truth.
- Peer churn stays entirely in the CLI.

**Main tradeoff.**

- Hub configuration is an imperative SSH step (`hub sync`) outside declarative IaC. Peer changes are not live until the operator syncs.
- Root SSH with `prohibit-password` replaces birbhomes' root-disabled pattern in exchange for a template-free cloud-init.

**Rejected alternative: render `wg0.conf` into cloud-init `user_data` from IaC.**

- The hub private key would land in DO droplet metadata and in both IaC states.
- Every peer change would alter `user_data` and force droplet replacement.
- It would make cloud-init a per-deployment template, breaking byte parity.

**Uncertain fact that would change the recommendation.** If Operatorworks policy *requires* root SSH login disabled (birbhomes `cloud-init.yaml.tmpl:1–30` shows the habit, not a written rule), I would change the design as follows:

- Template the cloud-init with exactly one `${ssh_public_key}` placeholder for a non-root sudo user.
- Restrict the placeholder syntax so that Terraform `templatefile` and a strict Go substitution behave identically.
- Change the parity check to compare rendered bytes for the shared cases.

## 15. Assumptions and evidence gaps

- **Go directive version.** `go 1.27.0` assumes Go 1.27 is released; local Go is 1.27.3, but birbhomes pins 1.26.6. Lower the directive if the fleet is on 1.26.
- **Pulumi DO SDK version.** Not in the packet; it is fixed by `go.sum` at implementation time.
- **Unpinned tool versions.** The golangci-lint version and action SHAs are not in the packet and must be pinned during implementation.
- **DO API specifics.** Default-VPC lookup by region, DOKS reserved ranges, the `ubuntu-24-04-x64` slug, the size and price defaults, and ufw's state on DO images are all unverified.
- **Client and platform behavior.** These are assumptions:
  - The WireGuard mobile apps' NAT64 handling of IPv4-literal endpoints.
  - The OS rule allowing a single active VPN.
  - Fake-IP use of `198.18/15` by proxy apps.
  - Docker's `192.168/16` pool.
- **Platform support.** Supported platforms are Linux and macOS; Windows permission semantics are a gap.
- **Pulumi module layout.** Pulumi building a module whose `replace` points at `../..` is assumed to work for local `pulumi up`.
- **No live or mobile evidence.** Wireguard, wg-quick, qrencode and the Pulumi CLI are absent locally. Live DO behavior, phone import and Crew pairing over the tunnel remain manual acceptance items.
