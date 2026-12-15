Latchlane’s admin machine is the system of record for a solo IPv4 WireGuard hub. It records the tier and IaC choice, allocates a quiet RFC1918 prefix, generates the hub and phone keys, and renders one cloud-init user-data blob. Pulumi Go and Terraform DigitalOcean are interchangeable actuators for the same droplet, tag, SSH key, tag-based firewall, and outputs. The phone joins by a split-tunnel QR in the official WireGuard app. Crew is reached afterward at an existing HTTPS name; this chunk does not change Crew or OpenPane.

The branch is `feat/solo-foundation` at `f28afb7c0f12c0bfc206b08edf735135fa373058`. The only in-repo edit is `README.md`. `LICENSE` stays as it is. Birbhomes, Crew, OpenPane, and Switchboard are read-only evidence.

## Ownership

The admin state directory owns secrets and allocation. Default path is `$XDG_STATE_HOME/latchlane`, or `~/.local/state/latchlane`. Mode `0700` on the directory and `0600` on every file. `init` refuses a path inside any git worktree, including this checkout.

IaC state lives under that same tree, never in the repo: a Pulumi file backend whose passphrase is prompted and not stored, and a Terraform local state file mode `0600`. Rendered user-data, which contains the hub private key, is `0600` there too.

The git tree owns policy only: the cloud-init template, the parity spec, golden fixtures with synthetic keys, CLI, skill, and docs. Droplets are created only by a later authorized apply. Tests never call DigitalOcean.

Interview facts are tier and IaC preference. Solo defaults are **solo** and **terraform**. Family, team, and company are stored, then the command returns without peers, keys, or a plan.

## Overlay

Default overlay is `10.90.0.0/24`. Hub address `10.90.0.1/24` on `wg0`, listen UDP `51820`. Spokes get a `/32` from `.2` upward. Each spoke `AllowedIPs` is the overlay prefix only, with persistent keepalive `25`. The hub peer entry for a spoke is that spoke’s `/32`. Spokes reach each other because the hub forwards `wg0` to `wg0`. There is no NAT, no `0.0.0.0/0`, no STUN, and no peer-to-peer endpoints.

`10.90.0.0/24` is ordinary RFC1918, clear of `192.168.0.0/16`, `10.0.0.0/24`, `10.0.1.0/24`, Docker `172.16.0.0/12`, and k3s `10.42.0.0/16` and `10.43.0.0/16`. Validation hard-rejects any prefix that overlaps those, overlaps `100.64.0.0/10` (including NetBird `100.83.0.0/16`), or is not RFC1918. `198.18.0.0/15` is rejected on purpose. `init` also takes an optional VPC prefix to reject. If a local interface overlaps the chosen prefix, `init` warns and non-interactive use requires `--ack-overlap`.

IPv4 only inside the tunnel. The droplet is created with IPv6 disabled so the public surface is the v4 firewall. Phone IPv6 stays on the native interface because `AllowedIPs` has no v6 prefix. Split tunnel is what keeps cellular and Wi-Fi usable. The official WireGuard app is the client; this overlay is not installed into a NetBird profile.

The DigitalOcean account’s VPC prefix is not in the packet. It is an operator-supplied denylist entry, not a hardcoded range.

## Types and flow

State file version is `1`. No migrator ships in this chunk.

```go
type Interview struct {
    Tier          string // solo | family | team | company
    IaC           string // terraform | pulumi
    RecordedAt    time.Time
}

type State struct {
    Version   int
    Interview Interview
    Overlay   Overlay // CIDR, hub address, wg0, port 51820, keepalive 25
    Hub       HubKeys // private and public; private stays in the 0600 file
    Peers     []Peer  // /32, keys, tombstone time
    Inputs    Inputs  // admin CIDR, region, SSH public key, size, max price, tag, name, alerts
    Applied   *Outputs
}

type PublicView struct { /* names, addresses, public keys, endpoint; no private keys */ }

type Outputs struct {
    HubPublicIPv4     string
    Endpoint          string // host:51820
    DropletID         string
    FirewallID        string
    OverlayHubAddress string
}
```

`PublicView` is the only struct the CLI may encode with `--json`. Secret fields use `json:"-"` on any type that can reach stdout. Disk state is a different type and is written by temp file plus rename at `0600`.

Allocator: lowest free host from `.2`, skipping network, broadcast, and `.1`. Removed peers free the address and keep a tombstone so the name cannot be reused. Reload checks uniqueness and membership and refuses to allocate if the file is inconsistent.

Keys: 32 bytes from `crypto/rand`, X25519 via `golang.org/x/crypto`. No `wg` binary. Hub keys are created at solo `init`. Phone keys are created at `peer add`. Both are generated on the admin machine.

Control flow:

1. `init` records the interview. A non-solo tier returns `{"ok":true,"continued":false}`.
2. Solo `init` validates inputs, writes state, generates the hub key.
3. `peer add` allocates and stores a spoke. `peer remove` tombstones it. `peer list` prints `PublicView`.
4. `render` writes hub config, peer configs, public handoff JSON, and secret user-data under the state directory.
5. `infra plan` shows the selected stack and changes nothing.
6. `infra apply --i-authorize` runs Terraform or Pulumi. Interactive use must type `apply latchlane`. The passphrase and user-data path are not process arguments.
7. Apply outputs feed `render`, which fills the phone `Endpoint`.
8. `peer qr` refuses unless stdout is a TTY, then a Bubble Tea model takes the alternate screen, draws the QR, and leaves it on `q`. The config is never written to the scrollback buffer by this program. After exit, the CLI tells the operator to clear emulator scrollback if the terminal ignores the alternate screen.
9. `infra sync --i-authorize` installs a later hub config over SSH and runs `wg syncconf` on the droplet. Cloud-init will not rerun; this is what makes add and remove real after the first boot.

`peer qr` before outputs exist fails closed, with no config text. `--json` never includes a private key or a client config. Scripted handoff is the `0600` peer file path.

## Module boundaries

Root module `github.com/operatorworks/latchlane`, `go 1.27.3` (the toolchain present here; birbhomes’ `1.26.6` pin is a different repo).

| Path | Role |
|---|---|
| `cmd/latchlane` | Flag parse, `--json`, exit codes |
| `internal/interview` | Tier and IaC record, stop rule |
| `internal/validate` | `netip` prefixes, `ssh.ParseAuthorizedKey`, price ceiling, SSH CIDR must not be `0.0.0.0/0` |
| `internal/overlay` | Denylist, overlap warning, allocator |
| `internal/keys` | Key generation |
| `internal/state` | Load/store, modes, worktree refusal |
| `internal/render` | `wg0` configs and the only cloud-init renderer |
| `internal/qr` | Bubble Tea alternate-screen QR |
| `internal/infraexec` | Plan/apply/sync behind an interface tests fake |
| `infra/cloud-init/hub.yaml.tmpl` | Single template |
| `infra/parity/spec.json` | Resources, inputs, outputs, firewall, case ids |
| `infra/pulumi` | Separate Go module, `replace` to the root, Pulumi mocks, no Pulumi CLI |
| `infra/terraform` | Terraform `1.17.3`, provider `digitalocean` `2.109.0` |

CLI commands: `init`, `peer add`, `peer remove`, `peer list`, `peer qr`, `render`. Helpers: `check` (modes, denylist, overlap, allocator, endpoint), `infra plan`, `infra apply`, `infra sync`, `recover` (re-render only; it does not mint keys). Missing required flags on a non-TTY exit `2`. Refusal (permissions, QR without a TTY, apply without authorization) exits `3`. Huh is the interactive form when flags are absent on a TTY. Lip Gloss styles the list and the QR frame. `--json` skips the TUI.

Cloud-init, rendered only by `internal/render.CloudInit`, follows the birbhomes shape at `infra/cloud-init.yaml.tmpl:1–30`: cloud-config, authorized key, root and password SSH disabled, unattended upgrades. It also installs `wireguard` and `nftables`, writes `net.ipv4.ip_forward=1`, writes `/etc/wireguard/wg0.conf` at `0600`, enables `wg-quick@wg0`, and installs a host nftables policy: default drop input, accept UDP `51820`, accept TCP `22` from the admin CIDR, accept input from `wg0`, accept forward only `wg0` to `wg0`. No masquerade and no forward to the public NIC.

Both stacks consume that rendered user-data string. They do not template a second copy. Resource order adapts birbhomes `infra/main.go:82–151`: validate, query sizes and reject unavailable or over-budget sizes (`:57–80`), then SSH key, tag, tag-based firewall, droplet, then optional monitor alert. Firewall: inbound UDP `51820` from `0.0.0.0/0`, inbound TCP `22` from the admin CIDR, outbound permitted. Outputs are exactly the five fields above. Alerts default off; when on, both stacks create one `digitalocean_monitor_alert` and the output set does not change.

`spec.json` is loaded by Pulumi and by Terraform (`jsondecode(file(...))`) for firewall rules and required input/output names. Provider schema for tags and alert thresholds is not in the packet. Use the provider `2.109.0` tag resource and one CPU alert whose type matches that schema; put the chosen constants in `spec.json` so the stacks cannot diverge. Image slug and size are required inputs with no invented price default. The quickstart shows `s-1vcpu-1gb` as an example the operator must check against live sizes.

## Files

New: the paths above, plus `internal/**/**_test.go`, `internal/render/testdata/hub.conf`, `internal/render/testdata/phone.conf`, `internal/render/testdata/user-data.yaml`, `infra/pulumi/Pulumi.yaml`, `infra/pulumi/main.go`, `infra/pulumi/main_test.go`, `infra/terraform/versions.tf`, `variables.tf`, `main.tf`, `outputs.tf`, `.terraform-version`, `.terraform.lock.hcl`, `tests/solo.tftest.hcl`, `infra/parity/parity_test.go`, `infra/README.md`, `docs/solo-quickstart.md`, `docs/connect-phone-to-crew.md`, `.agents/skills/latchlane-setup/SKILL.md`, `.agents/skills/latchlane-setup/references/interview.md`, `.github/workflows/ci.yml`, `.gitignore` for `*.tfstate`, `.terraform/`, and `.pulumi/`.

Skill frontmatter:

```yaml
name: latchlane-setup
description: Record Latchlane tier and IaC preference, then set up a solo WireGuard hub and hand the phone a terminal QR. Stops after recording family, team, or company.
```

`references/interview.md` states the two questions, the defaults, the stop, and the rule that private keys are not copied into the skill transcript.

`README.md` is updated in place: what solo is, the prefix justification, state location, both IaC docs side by side, and the excluded list (DNS, reverse proxy, private HTTPS hostname, full tunnel, key rotation and backup automation, migrations, hosted control plane, other tiers, live provisioning from tests).

## Implementation order

1. Root `go.mod`, `.gitignore`, `internal/state` modes and versioned schema.
2. `internal/validate` and `internal/overlay`, with denylist, overlap, and allocator tests.
3. `internal/keys` and `internal/render`, including golden hub, phone, and user-data fixtures.
4. CLI interview, peer commands, `render`, `check`, `recover`, JSON redaction tests.
5. Bubble Tea QR and non-TTY refusal.
6. `infra/cloud-init/hub.yaml.tmpl` and `infra/parity/spec.json`.
7. Pulumi program and mocks, covering firewall, budget, and invalid admin CIDR, SSH, and overlay. Assert no NetBird or backup resources.
8. Terraform module, `terraform test` mock provider, `fmt`, `validate`.
9. Parity test: same resource types, input names, output names, firewall JSON, and identical user-data bytes for one fixture. Missing case ids fail the test.
10. `infraexec` plan/apply/sync with a fake runner. No live provider.
11. Skill and interview reference.
12. README, solo quickstart, and Crew phone doc.
13. GitHub Actions for the commands below. No `DIGITALOCEAN_TOKEN` and no Pulumi CLI.
14. `internal/netns` handshake test that skips unless `wg` exists and the process has `CAP_NET_ADMIN`. It is not a CI requirement on this machine.

One Codex session implements that sequence on this branch. It does not apply, open a PR, or merge. After it is green, one review-gauntlet cycle uses opus, sol, and grok, with `CLAUDE_CODE_OAUTH_TOKEN` unset and without Fable or Astra. The operator opens the PR; Matt reviews and merges.

## Compatibility, failure, recovery

Active users and compatibility are not required, and there is no prior Latchlane state. Version `1` is a seam only. `init` will not overwrite an existing state directory.

Lost state means lost keys. This chunk does not back them up. `recover` only rebuilds files from intact state. A failed apply is re-run with the same state; IaC converges, and the CLI does not invent a second hub key. Pulumi passphrase failure stops with a redacted error. Terraform state left world-readable fails `check`. Sync writes a temp config on the droplet and keeps the previous file if `wg syncconf` fails. QR and JSON paths have no secret to clean up beyond the operator clearing a misbehaving terminal’s scrollback.

## Docs for the phone and Crew

`docs/connect-phone-to-crew.md` is explanation only. Crew’s app needs an HTTPS server address and an invitation that lasts ten minutes (`CrewConnectionViews.swift:31,110`, `Endpoint.swift:7–17`). Latchlane does not mint invitations or change Caddy.

Recommend the existing trusted hostname, pointed at a Crew address inside `10.90.0.0/24`. The operator adds the existing Crew host as a Latchlane peer and installs that rendered config on the host. That is an operator step, not a change to the Crew or OpenPane repos. The name has to be one the phone already trusts; a bare overlay IP will not match the existing certificate.

The other option is the unchanged public HTTPS endpoint.

Genuine over-tunnel success: the name resolves to an address in the Latchlane prefix, Crew connects while the tunnel is up, and the same connection fails when the tunnel is down. Public fallback: the connection still works with WireGuard down. Create the Crew invitation immediately before redeeming it.

Crew’s current overlay prefix is not in the packet. The doc must not claim the hostname already points at `10.90.0.0/24`.

## Acceptance and verification

- Family, team, and company each write an interview record and create no keys, peers, or plans.
- Solo state is `0700`/`0600` and outside the checkout.
- First phone is `10.90.0.2/32`, second is `10.90.0.3/32`; a removed name stays reserved; its address can be reused.
- `10.90.0.0/24` passes. Overlaps of the denylist, `100.64.0.0/10`, and `198.18.0.0/15` fail.
- Golden hub config is `wg0`, `.1/24`, port `51820`, spoke `/32`. Golden phone config is keepalive `25`, `AllowedIPs` of the prefix, no DNS, no default route.
- `peer list --json` and a failed `peer qr` contain no private key.
- QR on a TTY test double enters the alternate screen and clears it on quit.
- Both mock plans emit the same five outputs and the same user-data hash. Alerts appear only when enabled.
- `terraform test` and `go test` pass with the provider token unset.
- Namespace handshake skips here because `wg` is absent.
- README, quickstart, Crew doc, and skill exist. No files change under the other repos.

```bash
gofmt -l .
go vet ./...
go test ./...
(cd infra/pulumi && go test ./...)
terraform -chdir=infra/terraform fmt -check -recursive
terraform -chdir=infra/terraform init -backend=false -input=false
terraform -chdir=infra/terraform validate
terraform -chdir=infra/terraform test
```

Those match the local toolchain: Go `1.27.3` and Terraform `1.17.3`. Pulumi CLI, `wg`, `wg-quick`, and `qrencode` are absent and are not required. CI runs the same gates. Parity is part of `go test` through `infra/parity`. A namespace run is optional and only when `LATCHLANE_WG_NETNS=1` and `wg` is present.

## Why this approach, and what would change it

The repo is empty, compatibility work is out of scope, and both IaC paths are mandatory. Putting policy in one Go renderer and one JSON spec lets mock tests prove parity without a Pulumi CLI or a live token, which is the toolchain this session actually has. Resource order and validation follow the cited birbhomes and Crew patterns without taking their NetBird or backup surface.

The main tradeoff is key custody. Generating both keys on the admin machine, and injecting the hub config as user-data, gives one boot path and identical mockable user-data. The hub private key therefore resides in the encrypted Pulumi backend or the `0600` Terraform state. The phone private key stays on the admin machine and in the QR.

The rejected alternative is `198.18.0.0/15`. It dodges every named RFC1918 conflict, and it is the wrong space for a trust-boundary overlay: it is benchmark interconnect space, and this design wants ordinary private routes on phones and on the hub. A quiet `10/8` prefix, a hard denylist, a local-overlap warning, and an operator VPC prefix cover the collisions the packet actually names.

The fact that would change the recommendation is the account VPC prefix, which the packet does not give. If it overlaps `10.90.0.0/24`, change `DefaultOverlayCIDR` and keep the denylist. A secondary unset fact is the Pulumi DigitalOcean SDK version that wraps provider `2.109.0`; pin that at implementation time from the registry, and do not invent it here.
