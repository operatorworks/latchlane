The central idea is a local, secret-bearing Go CLI that owns WireGuard configuration, paired with two equivalent DigitalOcean deployments. Pulumi and Terraform provision the same host; neither receives WireGuard private keys. The CLI renders configuration for that host and provisions phones through the official WireGuard app.

Only `README.md` and `LICENSE` exist in the target repository according to the packet. Every other path and symbol below is proposed. This proposal does not require changes to any reference repository.

**Scope and ownership.** Ship the solo tier directly, without feature flags or compatibility machinery. The interview records `solo`, `family`, `team`, or `company`, plus an IaC preference whose stated default is Pulumi Go. Selecting any future tier records that choice and stops with “not implemented”; it must not create keys, deployment artifacts, or infrastructure.

The CLI owns:

- The interview, overlay addressing, hub keys, peer public keys, allocation history, and configuration revisions.
- Temporary phone private keys and provisioning configurations.
- Protected local artifacts and redacted machine-readable output.

Each IaC implementation owns its own DigitalOcean resources and state. One hub uses exactly one selected IaC implementation. Switching an existing deployment between state owners is excluded; recording an IaC preference is not a migration mechanism.

Cloud-init owns initial packages, SSH policy, forwarding, and host firewall configuration. An operator installs subsequent WireGuard configuration rendered by the CLI. The skill conducts the interview and describes handoffs; it does not become another source of configuration state.

**CLI structure and interfaces.** Use module `github.com/operatorworks/latchlane`, with standard-library command parsing and shared service functions beneath both interactive forms and scripting interfaces. Use Huh for forms, Bubble Tea for the interactive session and temporary QR display, and Lip Gloss for presentation. Use `wgtypes` for key generation and validation, `ssh.ParseAuthorizedKey` for SSH inputs, and a Go QR encoder so `qrencode` is unnecessary.

Proposed boundaries:

| Proposed path | Responsibility and principal symbols |
|---|---|
| `cmd/latchlane/main.go` | Exit status, command dispatch, stdout/stderr discipline |
| `internal/cli/` | `Run`, argument parsing, JSON envelopes, interactive adapters |
| `internal/model/` | `State`, `DeploymentSpec`, `Peer`, `Allocation`, `ProvisioningRecord` |
| `internal/store/` | `Store.WithTransaction`, protected writes, locking, recovery |
| `internal/network/` | `ValidateOverlay`, `FindInterfaceOverlaps`, `AllocatePeer` |
| `internal/wireguard/` | `GenerateKeyPair`, `RenderHub`, `RenderPhone` |
| `internal/provision/` | `CreatePeer`, `FinalizePhone`, `ShowQR`, `WriteQR` |
| `internal/bootstrap/` | Embedded `cloud-init.yaml.tmpl`, `RenderCloudInit` |
| `internal/iac/` | `Prepare`, normalized inputs, handoff artifacts |
| `internal/contract/` | Shared IaC resource/input/output contract and test fixtures |

Dependency versions must be selected and pinned during implementation; the packet does not establish compatible Charm, Pulumi SDK, QR-library, or lint-tool versions.

The command surface is:

```text
latchlane init
latchlane peer add
latchlane peer remove
latchlane peer list
latchlane peer qr
latchlane peer finalize
latchlane render
latchlane iac prepare
latchlane doctor
```

Every command accepts explicit flags for unattended use and `--json` for a versioned, redacted result. Interactive forms call the same validation and service methods. Missing required arguments in noninteractive mode fail without prompting.

`iac prepare` is justified because both IaC paths need identical validated inputs and cloud-init bytes. `doctor` explains overlap, permission, pending-configuration, and provisioning problems. `peer finalize` removes the locally retained phone secret after import.

**State and secret handling.** The proposed version-one schema is:

```text
State {
  schemaVersion, revision, interview,
  deployment: DeploymentSpec?,
  hub: { privateKey, publicKey, address }?,
  peers: []Peer,
  allocations: []Allocation,
  pendingProvisioning: []ProvisioningRecord
}

DeploymentSpec {
  iac, region, size, maxMonthlyDropletUSD,
  adminCIDR, sshPublicKey, overlayCIDR,
  udpPort: 51820, optionalAlerts
}

Peer {
  id, name, publicKey, address,
  createdAt, removedAt?
}

Allocation {
  address, peerID, status: active | retired
}
```

A provisioning record references a separate protected phone-config file; its contents never enter JSON output. Public endpoint information comes from an explicit import of the selected IaC output file. The CLI checks the output contract and rejects a missing or invalid IPv4 endpoint.

Default state goes under a platform-appropriate user state directory outside a checkout; `--state-dir` overrides it. All managed directories use `0700`; all managed files use `0600`. Resolve paths before writing, reject symlinks at managed paths, and reject destinations inside a Git checkout. Existing insecure permissions cause a repair instruction rather than silent secret access. Apply the same rules to rendered configurations, QR images, manifests, and exported IaC outputs.

Transactions acquire an exclusive lock, validate the existing schema, write and sync a temporary file, rename it atomically, and sync the directory. An interrupted transaction leaves either the old state or the committed replacement. Peer creation stages its secret file before committing its reference; interrupted unreferenced staging files are identified by `doctor` and removed through explicit cleanup.

Errors, tracing, subprocess output, and JSON must never contain private keys, configurations, QR payloads, tokens, or passphrases. Golden tests use conspicuously synthetic fixture keys.

The POSIX permission requirements make Linux and macOS the proposed initial admin platforms. Windows support is an assumption gap, not a claimed capability.

**Networking and allocation.** Default to configurable `10.77.0.0/24`, with hub `10.77.0.1` on `wg0`. This avoids the supplied LAN ranges, Docker’s stated `172.16/12`, and k3s’s `10.42/16` and `10.43/16`. It cannot guarantee avoidance of a user’s broader `10/8` networks or their DigitalOcean VPC.

Use RFC1918 space because this is a private routed network. Reject benchmarking space such as `198.18.0.0/15`, and reject all of `100.64.0.0/10`, including NetBird’s `100.83.0.0/16`. Accept only appropriately sized RFC1918 IPv4 prefixes; reserve the network address, broadcast address, and first usable address for the hub.

Allocate the lowest address never previously allocated. Removed peers leave retired allocations, preventing stale configurations from acquiring another peer’s identity through address reuse. Exhaustion produces an explicit error; resizing and network migration are excluded.

Before initialization, warn on overlap with local interface prefixes. An interactive session requires acknowledgment; scripting requires an explicit acknowledgment flag. The docs also require checking the intended DO VPC and phone-side networks, which cannot be discovered from the admin machine’s interfaces.

The routing model is fixed:

- Hub peers receive one `/32` each in hub `AllowedIPs`.
- Phones route only the overlay prefix through the hub.
- Phones use the public hub IPv4 endpoint on UDP `51820` and persistent keepalive `25`.
- The hub forwards overlay traffic between `wg0` peers and accepts access to its own overlay address.
- There is no masquerading, default route, relay, STUN, or direct peer NAT traversal.

IPv6 remains on the device’s existing connection. This is IPv4 split tunneling, so it provides neither IPv6 privacy nor full-tunnel privacy. Mobile coexistence with another VPN depends on the phone platform and client; simultaneous operation must not be promised. Overlapping remote networks can still require a different overlay.

**Configuration and phone lifecycle.** The control flow is:

1. `init` records the interview and selected deployment inputs, validates them, and creates the hub key locally for solo.
2. `iac prepare --iac pulumi|terraform` produces protected handoff files.
3. The operator explicitly authorizes and runs the selected IaC deployment.
4. The operator imports its outputs.
5. `peer add` generates the phone key locally, commits its public identity and address, and stages its import configuration.
6. `render` writes a revisioned hub bundle containing `wg0.conf` and an inspectable installation script.
7. The operator securely transfers and installs that revision, then imports the phone through QR.
8. `peer finalize` removes the staged phone configuration and private key.

`render` reports that a configuration was generated, not that it was deployed. Likewise, `peer remove` immediately changes desired state but reports “revocation pending installation” until the operator installs the new hub configuration. No command falsely claims remote synchronization.

The generated installation script validates the candidate with WireGuard tooling before replacement. First installation enables `wg-quick@wg0`; peer-only updates use a stripped configuration with `wg syncconf`. It preserves the previous protected configuration until activation succeeds and documents restoration after failure. Changes to the overlay or bootstrap firewall inputs after provisioning are rejected as unsupported reconfiguration.

QR display requires a trusted local TTY and an explicit secret-reveal acknowledgment. Render it in an alternate screen, remove it on dismissal, and emit no payload to logs or ordinary output. A script can instead request a `0600` QR image outside a checkout; JSON returns only its path and metadata.

Alternate-screen clearing cannot guarantee removal from terminal recording, screenshots, multiplexers, or forensic storage. Documentation must say to disable recording, use a trusted terminal, remove provisioning artifacts after scanning, and understand that unlinking is not guaranteed secure erasure. If a phone loses its configuration after finalization, remove that peer and enroll a new one.

**DigitalOcean parity.** Proposed paths are `infra/pulumi/` and `infra/terraform/`, with a shared contract under `internal/contract/` and one cloud-init source at `internal/bootstrap/cloud-init.yaml.tmpl`.

Both paths create:

- One SSH key, one tag, one droplet, and one tag-targeted cloud firewall.
- Public inbound UDP `51820`.
- Inbound TCP `22` restricted to the validated admin CIDR.
- Required ICMP handling and permitted outbound traffic.
- The same optional monitor alerts, enabled only with valid recipient inputs.

Both expose exactly:

```text
hub_public_ipv4
endpoint
droplet_id
firewall_id
overlay_hub_address
```

Both accept the same region, size, maximum monthly droplet price, SSH key, admin CIDR, overlay, and optional-alert inputs. Reject unrestricted SSH CIDRs, invalid authorized keys, unavailable size/region combinations, excessive droplet price, and invalid overlays before resource creation.

The price guard covers the provider’s droplet price, not a promised total bill including transfer, tax, or optional services. The actual available sizes, regions, image, and prices remain provider-time facts; there is no live DO evidence in this packet.

`iac prepare` renders cloud-init once and emits the same bytes for either engine. Its manifest contains normalized inputs and the cloud-init digest. Pulumi consumes these through the shared Go package; Terraform consumes generated variables and the cloud-init file, with equivalent native validation. Both verify the expected contract and artifact digest. Hand-editing generated artifacts is unsupported.

Cloud-init installs `wireguard-tools`, `nftables`, and unattended upgrades; enables IPv4 forwarding; creates a non-root sudo administrator; disables root and password SSH; and installs a persistent host firewall. The host permits established traffic, loopback, necessary ICMP, admin-CIDR SSH, and WireGuard UDP. Forwarding permits only overlay-to-overlay traffic through `wg0`; other forwarding is dropped. It contains no WireGuard private key.

Use an encrypted Pulumi file backend outside Git with passphrase input that never appears in arguments, logs, or artifacts. Terraform’s default documented state location is a protected directory outside Git, with restrictive permissions; document an encrypted backend as an alternative. Neither CLI nor skill runs `apply`. Each workflow stops at a reviewable plan and requires explicit authorization before the operator executes apply.

Provider-schema availability for equivalent size/region/price queries is an evidence gap. The implementation must verify it before coding the two validation adapters; it must not quietly weaken one path.

**Exact repository changes.** Replace the existing three-line `README.md` with the product scope, prerequisites, safety model, command examples, and side-by-side IaC entry points. Keep `LICENSE` unchanged.

In addition to the modules above, propose:

```text
go.mod
go.sum
.golangci.yml
.github/workflows/ci.yml
infra/pulumi/{go.mod,go.sum,Pulumi.yaml,main.go,main_test.go}
infra/terraform/{versions.tf,variables.tf,main.tf,outputs.tf}
infra/terraform/{.terraform-version,.terraform.lock.hcl,README.md}
infra/terraform/tests/installation.tftest.hcl
docs/solo-quickstart.md
docs/connect-your-phone-to-crew.md
docs/recovery.md
.agents/skills/latchlane-setup/SKILL.md
.agents/skills/latchlane-setup/references/interview.md
```

`SKILL.md` has YAML `name` and `description` frontmatter. Its interview reference records tier, IaC preference and default, network conflicts, admin CIDR, SSH key, region, budget, and optional alerts. It explicitly stops after recording future tiers and requires separate apply authorization.

**Crew documentation.** Recommend an already trusted HTTPS hostname that resolves to the Crew server’s overlay address. This assumes the existing certificate, resolution, and HTTPS listener already work for that address. Latchlane implements none of DNS, certificates, reverse proxying, or Crew changes.

Describe the unchanged public HTTPS endpoint as a second option. It can complete phone pairing, but successful pairing through it is not proof of overlay access.

The documented check uses a fresh invitation within its ten-minute validity period, the official WireGuard client, and the Crew HTTPS address. For genuine tunnel acceptance, confirm that the hostname resolves to the Crew overlay address and correlate the connection with traffic on the hub’s `wg0` to that overlay address and port `443`. WireGuard handshake counters alone are insufficient. Never put the invitation into artifacts or logs.

If the required private HTTPS setup does not already exist, document it as an unmet prerequisite; do not expand this chunk to implement it.

**Dependency-ordered implementation units.**

1. Establish Go module, pinned tooling, schema, validation fixtures, network policy, and the IaC contract.
2. Implement protected storage, atomic transactions, locking, allocator, key handling, and redaction.
3. Implement configuration rendering, staged phone provisioning, QR handling, and recovery behavior.
4. Implement commands and interactive adapters over those services.
5. Implement the single cloud-init source, Pulumi resources/mocks, Terraform resources/mock tests, and parity enforcement.
6. Complete both deployment guides, recovery documentation, skill, and Crew phone instructions.
7. Run the complete verification suite, then one review-gauntlet cycle with `opus,sol,grok`, keeping `CLAUDE_CODE_OAUTH_TOKEN` unset and using neither Fable nor Astra. Resolve findings and rerun affected checks.

This is one fresh implementation session on the supplied branch. It ends with a reviewable working tree; the operator opens the PR, and Matt reviews and merges. No implementation-session step provisions live infrastructure.

**Verification and acceptance.** Pin Go `1.27.3` and Terraform `1.17.3`, matching the supplied local tool evidence. Start Terraform with provider `2.109.0`, evidenced by Crew, and commit its lockfile. Pin a lint release compatible with the selected Go version; that release is not established by the packet.

The following are proposed exact gates, not claims about existing scripts:

```bash
gofmt -l cmd internal infra/pulumi
go vet ./...
go test -race -count=1 ./...
golangci-lint run ./...

go -C infra/pulumi vet ./...
go -C infra/pulumi test -race -count=1 ./...
golangci-lint run ./... --path-mode=abs
```

Run the final lint command from `infra/pulumi`. CI fails if `gofmt -l` prints any paths.

```bash
terraform -chdir=infra/terraform fmt -check -recursive
terraform -chdir=infra/terraform init -backend=false -input=false
terraform -chdir=infra/terraform validate
terraform -chdir=infra/terraform test
go test ./internal/contract -run TestIaCParity -count=1
```

Terraform initialization downloads providers; mock tests make no live provisioning calls. Pulumi tests use Go mocks and require no Pulumi CLI.

Required test behavior includes:

- Golden hub/phone configurations with exact routes, endpoint, port, and keepalive.
- Allocation boundaries, exhaustion, retired-address preservation, and concurrent mutation.
- Permission failures, checkout rejection, symlink rejection, interrupted transactions, and secret-free output/errors.
- QR payload round-trip, TTY refusal, protected image output, and finalized-secret removal.
- Matching validation cases across both IaC paths.
- Equivalent resources, tag targeting, firewall rules, optional alerts, input/output names, and cloud-init bytes.

`TestIaCParity` compares normalized resource reports from Pulumi mocks and Terraform mock-test plan results against the shared contract. CI must generate those reports in the same job before comparison; checked-in snapshots alone are insufficient.

Add a separate, capability-probed Linux test:

```bash
go test -tags=wireguard_integration ./internal/integration \
  -run TestNamespaceHandshake -count=1 -v
```

It creates an isolated hub and two peer namespaces, verifies both handshakes, hub access, and peer-to-peer forwarding, then removes one peer and verifies loss of access. It skips with a clear reason when WireGuard, namespace privileges, or required tools are unavailable. Since `wg` and `wg-quick` are absent locally, that skip cannot count as handshake evidence. CI should provide a Linux job with the capabilities to run it.

User acceptance is complete when both mocked IaC paths pass parity; the CLI produces protected, importable phone configuration; rendered configuration supports hub and peer access without internet default routes; removal clearly requires host installation; and the documented mobile/Crew checks can distinguish overlay access from public fallback. Actual DO and phone acceptance remain manual evidence gaps until an authorized operator performs them.

This approach fits a new product with no active users: one local authority for secrets, a narrow WireGuard model, and two infrastructure paths constrained by executable parity checks. Its main tradeoff is the explicit operator handoff between desired configuration and installation. A remote-management agent could hide that handoff, but would introduce credentials, reconciliation, and a control-plane lifecycle outside this foundation.

The uncertain fact most likely to change the recommendation is whether the existing Crew deployment already supports trusted HTTPS at its overlay address. If it does not, Latchlane can still complete the WireGuard foundation, but private Crew pairing cannot be accepted within the stated exclusions.
