Improve this selected implementation design while preserving the user's outcome and constraints. Trace it as a coding agent would. Identify concrete corrections to ownership, interfaces, sequencing, compatibility, error/recovery, observability, or verification. Prefer a smaller coherent correction. Propose another architecture only if evidence shows this one cannot satisfy a hard constraint. Do not implement, use tools, delegate, invoke skills, or edit files. All evidence is in this packet; identify gaps instead of inventing facts.

Map every explicit requirement to a plan location and acceptance criterion; flag missing coverage. Then return findings with priority (blocking/improvement), plan location, supporting source evidence or evidence gap, implementing-agent failure mode, and proposed correction. Omit style-only preferences. If no material findings exist, say `No material findings` after the coverage map. Keep the result concise and distinguish implementation gates from product blockers.

## Verbatim request

Invoke $implementation-plan with plan name "solo-foundation" for the repository at /workspace/op-sessions/latchlane (GitHub operatorworks/latchlane, currently only README.md and LICENSE). You are on branch feat/solo-foundation, created off origin/main. Do NOT ask the user any questions: every answer you need is below. Planning only. Do not implement code, do not open a PR, do not merge, and do not provision any cloud resource.

## Hard rules for this run
- Use the Claude, Codex and Grok subscription CLIs for the three panel seats exactly as the skill describes (opus, sol, grok). The environment already has CLAUDE_CODE_OAUTH_TOKEN unset so the claude CLI uses the real claude.ai subscription login; keep it unset. Never print any token.
- Do NOT use the Fable or Astra models anywhere (no extra Fable/Astra plan reviews). Those are reserved for another project.
- Write the plan to /workspace/op-sessions/latchlane/.agents/plans/solo-foundation/ (00-overview.md, numbered work files, NN-execution-handoff.md, plus research/ with brief, decision, proposals, refinement and dispositions per the skill).
- When the plan is finished, run: git add .agents/plans/solo-foundation && git commit (message like "plan: solo-foundation implementation plan") && git push -u origin feat/solo-foundation. Do NOT open a pull request. Do not commit anything else. Do not push to main.
- Never put private keys, tokens, passwords or real secrets in the plan or research files.

## Application context (user-confirmed by Matt Spurlin, the owner, on 2026-12-10T22:56:00-05:00)
- has_active_users: false
- backward_compatibility_required: false
- feature_flags policy: Matt said "no flags, just ship it". Both booleans are false, so record feature_flags as "not-applicable" and note in the text beside the JSON that the policy is no feature flags.
- confirmed_at: 2026-12-10T22:56:00-05:00. Compute confirmation_digest exactly as plan-format.md specifies.
Treat these as confirmed by the user. Do not leave the plan Blocked on application context.


## STANDING RULE from Matt for all operatorworks repos (added Dec 10, 2026): IaC parity
Any IaC in operatorworks repos MUST support BOTH Terraform and Pulumi (Go), kept at parity and both maintained. For latchlane this means the plan MUST include BOTH a Pulumi Go DigitalOcean hub program AND a Terraform DigitalOcean hub module, with the SAME resources (droplet, tag, cloud firewall UDP 51820 public + SSH only from admin CIDRs + outbound allowed, SSH key, optional monitor alerts), the SAME inputs and validation rules (admin CIDR checks, region, SSH key parse, size/price check, overlay CIDR validation), the SAME cloud-init (a single shared source template/file, so the two cannot drift; decide where it lives and how both consume it), and the SAME outputs (hub public IPv4, hub endpoint host:port, droplet id, firewall id, overlay hub address). The plan must also specify: both docs sections showing both paths side by side; unit/mock tests for both (Pulumi mocks in Go; terraform test with mock_provider and terraform validate/fmt -check); a parity check (a script or Go test that fails CI if the two diverge on resource set, inputs, outputs or cloud-init content); the CLI and skill handing off to whichever the user picks (a flag such as --iac terraform|pulumi, with the interview asking which they prefer and defaulting to a stated choice); a CI workflow running both toolchains' checks; encrypted/local-state-outside-git guidance for both (Pulumi passphrase file backend, Terraform local state outside the repo or an encrypted backend note). terraform is available on the box via mise shims; pulumi is not installed, so plan its tests to run via go test with Pulumi mocks (no pulumi CLI needed) and mark CLI-dependent steps optional. Size the work packages accordingly (still one implementation session + one review-gauntlet cycle), and add parity to the definition of done. Do not defer the Terraform module to a later chunk.

## Product
latchlane is a suite of (1) agent skills, (2) a Go CLI, and (3) IaC that sets up plain WireGuard and uses it the way Matt currently uses NetBird, with as little complexity as possible. It is meant to replace Tailscale and NetBird for Matt. It will also be recommended to users of github.com/operatorworks/crew as the secure way to connect a phone to their Crew server. The skills must interview the user and set things up appropriately for four audiences: just themselves (solo), family, team, whole company.

## This planning chunk: "latchlane solo foundation" (Matt approved)
Goal: one person can stand up a WireGuard hub-and-spoke network and connect their phone, with an agent skill guiding them, a small CLI, and one IaC module.

In scope:
1. Repo layout and conventions. Agent skills live at .agents/skills/<name>/SKILL.md with YAML frontmatter (name, description) and a references/ directory, optionally scripts/ and tests/, following the birbhomes convention (see background paths below). Proposed first skill: latchlane-setup with references/interview.md and others as needed.
2. An interview skill that asks who the network is for (solo, family, team, company) and records the answer as the tier. Only the solo path is implemented in this chunk. Family, team and company are only RECORDED by the interview and DOCUMENTED as planned; the skill should tell users those tiers are not implemented yet.
3. A Go CLI using charmbracelet libraries (bubbletea, lipgloss, huh, etc., plus bubbles/log as appropriate) so the experience is polished. Proposed commands, which you should refine into a final command set: init (create hub keys and state outside git), peer add / remove / list, peer qr <name> (render a phone config as a terminal QR code), render (hub and client wg-quick configs), plus whatever status/doctor/infra helper commands are justified. Every command should also work non-interactively (flags, --json where useful) so agent skills can drive it; the TUI/huh forms are the interactive layer. Private keys must never be printed to logs or committed. The CLI must pick sane file permissions (0600/0700) and keep state outside the git repository.
4. IaC (BOTH Terraform AND Pulumi Go, at parity; see the standing rule below): Pulumi in Go on DigitalOcean, modeled on birbhomes infra/, PLUS an equivalent Terraform module for DigitalOcean (modeled on /workspace/op-research/crew/infra/digitalocean: versions.tf, variables.tf, main.tf, outputs.tf, .terraform-version, .terraform.lock.hcl guidance, tests/*.tftest.hcl with a mock provider, README.md). Each of the two implementations provides: a droplet, a tag, a cloud firewall (UDP 51820 public for WireGuard, SSH limited to admin CIDRs, outbound allowed), cloud-init installing wireguard-tools and enabling IPv4 forwarding, key-only SSH user, unattended upgrades, and encrypted local Pulumi state kept outside git (file backend, passphrase secrets provider). Validate inputs the way birbhomes infra/main.go does (admin CIDR checks, region, SSH key parse, price/size check). Include Pulumi-mock unit tests like infra/main_test.go. Decide where in the repo this lives (e.g. infra/) and how the CLI and skill hand off to it. Provisioning is never done by the plan or tests; the skill must require explicit user authorization before any cloud apply.
5. Docs: README, a solo quickstart, and a section "Connect your phone to Crew" in latchlane's own docs. The Crew iOS app asks for an "HTTPS server address" and a ten-minute invitation (see crew paths below), so the quickstart must explain that after the phone joins the WireGuard network, the Crew server must be reachable at an HTTPS address over the tunnel, and describe the options plainly (for example a hostname that resolves to the overlay IP with a certificate the phone trusts, or the existing Crew public HTTPS endpoint kept as-is) without implementing a reverse proxy or DNS server. Changes to the crew or openpane repositories are OUT of scope; only latchlane docs.
6. Tests: config rendering (golden files), overlay address allocation, file permissions and secret-handling tests, QR output tests, and, where the kernel allows, an optional network-namespace WireGuard handshake integration test that is skipped cleanly when unavailable. Define the exact verification commands (go vet, go test, gofmt, lint config) and a CI workflow file for GitHub Actions.

Network design decisions already made by Matt:
- Topology: hub-and-spoke through a hub with a public IP (DigitalOcean droplet for v1). Spokes (phone, laptop) dial the hub; PersistentKeepalive 25; no relays, no STUN; no direct peer-to-peer NAT traversal.
- Phone private keys are GENERATED ON THE ADMIN MACHINE and delivered to the phone via QR code (WireGuard iOS/Android app scans the QR). Private keys are never printed to logs, never written to the repo and never committed. The plan must address how the QR/config is shown without leaving it in scrollback or logs where feasible, and how the admin deletes or protects local copies.
- Must COEXIST with the existing self-hosted NetBird overlay 100.83.0.0/16 (Matt's birbhomes) and Tailscale 100.64.0.0/10 (CGNAT range, which contains NetBird's range). So the default overlay must NOT be anywhere in 100.64.0.0/10, and must also avoid common home LANs (192.168.0.0/16 common subnets like 192.168.0.x/1.x, 10.0.0.0/24, 10.0.1.x, 172.16-31 Docker defaults such as 172.17.0.0/16, and the DigitalOcean VPC defaults, plus k3s defaults 10.42.0.0/16 and 10.43.0.0/16 which Matt's cluster uses, and Matt's apartment LAN 10.0.0.0/24). The default must be CONFIGURABLE, with validation that rejects overlaps with the 100.64.0.0/10, NetBird, Tailscale ranges and warns on overlaps with local interfaces. You choose and justify the concrete default CIDR (for example a /24 or /16 carved from 10.x outside those ranges, or from 198.18.0.0/15 or another well-reasoned block; weigh each against real-world conflict risk and justify). Include IPv6 handling decision (likely IPv4-only v1, state it).
- No DNS server and no reverse proxy / private HTTPS hostnames in this chunk (document as planned).

Explicit NON-GOALS: family/team/company tier implementation (only recorded by the interview and documented as planned); reverse proxy or private HTTPS hostnames (like NetBird's proxy); exit nodes / full-tunnel internet routing; a DNS server; key rotation and backup automation; migrating birbhomes off NetBird or Tailscale; edits to the crew or openpane repos; a hosted control plane or any server-side service beyond the WireGuard hub; any real cloud provisioning.

## Background to read (all local on this box)
birbhomes (Matt's private repo; clone is at /workspace/op-research/birbhomes, read-only reference; do not modify):
- /workspace/op-research/birbhomes/infra/main.go, main_test.go, cloud-init.yaml.tmpl, README.md, Pulumi.yaml, go.mod  (Pulumi Go DigitalOcean IaC to model on)
- /workspace/op-research/birbhomes/scripts/pulumi-local.py (encrypted local state wrapper)
- /workspace/op-research/birbhomes/docs/netbird-plan.md, netbird-bootstrap.md, operations.md (how NetBird is deployed/used; groups matt-devices and apartment-servers; address range 100.83.0.0/16; iPhone enrolled via official NetBird iOS app)
- /workspace/op-research/birbhomes/.agents/skills/netbird-onboard/SKILL.md and netbird-droplet/SKILL.md (skill convention: YAML frontmatter name/description, references/, safety rules about secrets and setup keys)
- /workspace/op-research/birbhomes/netbird/topology.yaml (policy intent: matt-devices <-> apartment-servers, default allow-all disabled)
crew (public; /workspace/op-research/crew; read-only):
- apps/apple/CrewKit/Sources/CrewViews/CrewConnectionViews.swift (pairing screen: "HTTPS server address" and a ten-minute invitation)
- apps/apple/CrewKit/Sources/CrewCore/Endpoint.swift (endpoint must be https; loopback http only in fixtures)
- apps/apple/README.md, docs/native-clients.md, deploy/vm/README.md (Caddy public on 443 proxying /v1/* to the gateway on 127.0.0.1:8080), docs/delegation-control.md and docs/webhooks.md (mention private Tailscale/NetBird access)
openpane (public; /workspace/op-research/openpane):
- AGENTS.md (says OpenPane, Crew and Switchboard run for one user on a private NetBird or Tailscale network; the overlay is the trust boundary; no device pairing in OpenPane)
Org conventions: switchboard and openpane use TypeScript/Node 24, plans live in .agents/plans/<name>/ as numbered files (see /workspace/op-research/crew/.agents/plans/trusted-codex and /workspace/op-research/openpane/.agents/plans/extensions-nav-crew-coworkers for examples of format). latchlane is Go for the CLI and IaC (Matt's decision). Go 1.27.3 is installed on the box; check go.mod toolchain pinning practice from birbhomes infra/go.mod. wg, wg-quick, qrencode and pulumi are NOT installed on the box; plan for tests that do not require them (e.g. use golang.zx2c4.com/wireguard/wgctrl keys or crypto/curve25519 for key generation) and say which verification steps need them as optional.
latchlane's current files: LICENSE (MIT, copyright operatorworks), README.md ("# latchlane / Help managing WireGuard"). Public repo.

## Things the plan must decide and document (do not leave them as questions for Matt)
- Final repo layout (cmd/latchlane, internal packages, infra/, .agents/skills/, docs/, .github/workflows/) and Go module path (github.com/operatorworks/latchlane).
- Final CLI command set, flags, state directory location and file formats (outside git; e.g. XDG paths), and how private keys are stored (0600) and protected.
- Chosen default overlay CIDR with justification, allocation algorithm for peers, and validation/warning rules.
- Hub config details: wg0.conf, listen port 51820, forwarding and firewall rules (nftables/iptables) so peers can reach each other and optionally the hub; whether peers can reach other peers by default in solo tier (solo = all of the user's own devices, so yes).
- How a phone reaches a Crew server: document both options plainly, name which is recommended, and state the exact acceptance check for the quickstart (the phone can open the Crew HTTPS address over the tunnel).
- Skill set (names, descriptions, references) and how skills drive the CLI non-interactively; the interview recording format (e.g. a small TOML/JSON file in the state dir) including tier = solo|family|team|company and what each unimplemented tier says.
- Security model and threat notes: key handling, firewall exposure, SSH limits, what is logged, QR display hygiene.
- Work packages in dependency order with exact verification commands, a CI workflow, and a definition of done. Make the work sized for ONE implementation session followed by one review-gauntlet cycle; split into clearly ordered packages but do not sprawl.
- Any genuinely open question that Matt could still answer: classify each as blocking or non-blocking per the plan format. Prefer to decide and record the assumption. Only mark blocking if implementation truly cannot proceed.

## Handoff (put this in the NN-execution-handoff.md)
A SEPARATE, fresh Codex CLI session will implement this plan on the SAME branch (feat/solo-foundation, in /workspace/op-sessions/latchlane), working through the work packages in order and committing as it goes, and then it will run $review-gauntlet to review the result. After that, Op (the orchestrating agent) will open a pull request for Matt to review and merge; the agents never merge. The handoff must tell the implementer: check out/stay on feat/solo-foundation, read the plan end to end, run the listed verification commands per package, run $review-gauntlet at the end with the seats opus,sol,grok (run it with CLAUDE_CODE_OAUTH_TOKEN unset), do not use Fable or Astra models, do not open a PR or merge, and never print or commit private keys.

## When finished
Print a short summary: chosen design, address range, CLI command set, layout, the final plan file list, open questions (blocking vs non-blocking), whether Status is Ready, and the commit SHA that was pushed.

## Repository evidence

# Solo foundation research brief

Target operatorworks/latchlane, feat/solo-foundation at f28afb7c0f12c0bfc206b08edf735135fa373058, identical to origin/main. Clean index and worktree at intake, zero dirty or untracked files. README.md:1–3 describes WireGuard management, LICENSE is MIT. No local AGENTS.md or parent AGENTS.md, code, toolchain, CI, or tracker configuration. Every implementation path is proposed except README.md. References are read-only; no cross-repo changes or requests.

## User mandate

Matt confirmed both active users and compatibility required false, feature_flags not-applicable (no flags, just ship it), at 2026-12-10T22:56:00-05:00. Plan for one fresh Codex implementation session on this branch and one review-gauntlet cycle with opus,sol,grok, CLAUDE_CODE_OAUTH_TOKEN unset, no Fable/Astra. Op later opens the PR, Matt reviews/merges. Planning only; no apply, code, PR, or merge. Never write real secrets to artifacts or logs.

A Go CLI (module github.com/operatorworks/latchlane, Charm Bubble Tea/Lip Gloss/Huh and appropriate related libraries), agent skill and two parity IaC paths stand up a plain WireGuard solo hub and connect a phone. Record solo/family/team/company in the interview with an IaC preference, default stated, and explicitly stop at recording the three future tiers. Skill convention .agents/skills/latchlane-setup/SKILL.md YAML name/description and references/interview.md. Commands to refine: init, peer add/remove/list/qr, render, justified helpers. All commands scriptable, safe JSON, interactive forms, 0700 directories and 0600 files outside any checkout. Generate phone and hub keys on admin machine, hand phone config directly to official WireGuard app via terminal QR, protect against scrollback/logging and explain cleanup. Define schema, allocator, recovery and exact tests.

IPv4 hub-spoke DO public endpoint UDP 51820, keepalive 25, solo peers reach one another and hub, no relay/STUN/direct NAT traversal. Choose configurable nonconflicting default and justify against RFC1918 vs benchmarking space, LANs 192.168/16 and 10.0.0/24 and 10.0.1/24, Docker 172.16/12, DO VPC, k3s 10.42/16 and 10.43/16. Reject 100.64/10 including NetBird 100.83/16, warn on local interface overlap, explain mobile coexistence and IPv6. Specify wg0, forwarding and host firewall. Exclude DNS/reverse proxy/private HTTPS hostname implementation, full tunnel, key rotation/backup automation, migrations, hosted control plane, other tiers and real provisioning.

Operatorworks standing rule requires Pulumi Go and Terraform DigitalOcean at full parity in this chunk. Same droplet, tag, SSH key, tag-based cloud firewall (public UDP 51820, admin CIDR SSH, outbound permitted), optional monitor alerts; same inputs and validation (admin CIDR, region, SSH parse, size/price, overlay); one cloud-init source (wireguard-tools, IPv4 forwarding, key-only SSH, unattended upgrades); same output surface (hub public IPv4, host:port endpoint, droplet ID, firewall ID, overlay hub address). Both docs side by side; CLI/skill handoff through --iac selection; explicit authorization before any apply. Encrypted file backend/passphrase for Pulumi, outside-git protected Terraform state or encrypted backend. Pulumi Go mocks with no CLI, Terraform mock_provider tests plus fmt/validate, parity check fails CI for drift in resources/inputs/outputs/cloud-init. No live provisioning in tests. Exact Go vet/test/gofmt/lint and GitHub Actions gates. Golden configs, allocation, permissions/secrets, QR, optional capability-probed WireGuard namespace handshake. Make parity part of definition of done.

Docs: README, solo quickstart, Connect your phone to Crew. Phone needs HTTPS and an invitation valid ten minutes. Explain existing trusted hostname resolving to Crew overlay address and an unchanged public endpoint as two options; recommend one and distinguish genuine over-tunnel success from public fallback. No software changes in crew/openpane.

## Local evidence

- birbhomes c6ea39e, infra/main.go:22–56 uses netip and ssh.ParseAuthorizedKey; :57–80 queries provider sizes for region, checks availability/price before resource creation, renders embedded template; :82–127 creates SSH key/tag/firewall before droplet; :129–151 optional monitor alerts and outputs. Adapt policy to solo, avoid copying NetBird/backup surface. infra/main_test.go:18–45 mocks invokes/resources, :60–153 exercises firewall, budget and invalid inputs. infra/Pulumi.yaml:1–3 Go runtime; infra/go.mod:3 pins Go 1.26.6 directly.
- birbhomes infra/cloud-init.yaml.tmpl:1–30 uses cloud-config with authorized key, root/password disabled, unattended upgrades. Infra README and scripts/pulumi-local.py:14–30 demonstrate local backend and protected passphrase input; never copy values. Docs netbird-plan.md:27, netbird-bootstrap.md:32–41 and operations.md:16–30 establish coexistence and official iPhone client; topology.yaml:80–86 connects device and server groups; default allow-all disabled. Skills netbird-onboard/SKILL.md:1–16 and netbird-droplet/SKILL.md:1–6 use frontmatter and guarded enrollment.
- crew 9d6aea1, infra/digitalocean/versions.tf:1–9 pins Terraform 1.17.3 and provider 2.109.0; files variables.tf, main.tf, outputs.tf and tests/installation.tftest.hcl:1–67 show validation, firewall and mock plans. Module has .terraform-version, .terraform.lock.hcl, README. Crew plan directory .agents/plans/trusted-codex shows ordered overview/work/handoff.
- crew apps/apple/CrewKit/Sources/CrewViews/CrewConnectionViews.swift:31,110 shows HTTPS server address and ten-minute invitation; apps/apple/CrewKit/Sources/CrewCore/Endpoint.swift:7–17 accepts HTTPS, HTTP only explicitly enabled for loopback fixtures. apps/apple/README.md and docs/native-clients.md describe pairing; deploy/vm/README.md:196–200 describes Caddy HTTPS proxy to loopback gateway; docs/delegation-control.md:10 and docs/webhooks.md:477 mention private overlay access.
- openpane 739814a, AGENTS.md:5 names overlay as trust boundary for OpenPane, Crew and Switchboard; .agents/plans/extensions-nav-crew-coworkers shows numbered documents. Switchboard 55e04a1 is context only; Go is set by Matt for Latchlane.
- Local Go 1.27.3 and Terraform 1.17.3 available; wg, wg-quick, qrencode, Pulumi CLI absent. New product with no migrations. No DO live evidence or mobile acceptance in this planning session.
# Additional verification

The proposal packet preserves the source snapshot used for all three seats. The following checks resolved evidence gaps during planning without changing the request or selection rubric.

- Local Terraform 1.17.3 initialized DigitalOcean 2.109.0 against Crew's lockfile in a disposable directory with the backend disabled and DO credentials unset. The schema exposed the tag, SSH key, firewall, Droplet and monitor alert resources and the sizes data source fields `slug`, `available`, `memory`, `price_monthly` and `regions`. Both documented provider bindings expose filtered size lookups. [Terraform sizes schema](https://docs.digitalocean.com/reference/terraform/reference/data-sources/sizes/), [Pulumi sizes schema](https://www.pulumi.com/registry/packages/digitalocean/api-docs/getsizes/), [alert resource](https://docs.digitalocean.com/reference/terraform/reference/resources/monitor_alert/).
- In disposable scratch Terraform tests, `terraform test -json -verbose` emitted `test_plan` events with `output_changes` and `resource_changes`. A DO mock plan using `override_during = plan` for sizes passed its price precondition and emitted a managed tag and output. No live cloud calls or resources. [Terraform mock provider reference](https://developer.hashicorp.com/terraform/language/tests/mocking).
- DO lists region-reserved NYC ranges 10.10/16, 10.13/16 and 10.17/16, and the default VPC is selected per region/account. A high 10/8 /24 can avoid the listed reserved ranges and still collide with an actual VPC. IANA designates 198.18/15 for benchmarking. [DO VPC range guidance](https://docs.digitalocean.com/products/networking/vpc/concepts/plan-your-network/), [default VPC selection](https://docs.digitalocean.com/products/networking/vpc/how-to/set-default-vpc/), [IANA special-purpose registry](https://www.iana.org/assignments/iana-ipv4-special-registry).
- Pulumi documents password-file input, explicit config path and preview/update plan constraints (experimental). The local backend needs protected metadata and secrets settings. Terraform's explicit local backend path and `TF_DATA_DIR` can both be external. [Pulumi environment variables](https://www.pulumi.com/docs/iac/cli/environment-variables/), [Pulumi preview](https://www.pulumi.com/docs/iac/cli/commands/pulumi_preview/), [Pulumi update plans](https://www.pulumi.com/docs/iac/operations/stack-management/update-plans/), [Terraform local backend](https://developer.hashicorp.com/terraform/language/backend/local), [Terraform CLI environment](https://developer.hashicorp.com/terraform/cli/config/environment-variables).
- WireGuard's quickstart confirms conventional port 51820 and recommends keepalive 25 for peers behind NAT that need it. [WireGuard quickstart](https://www.wireguard.com/quickstart/).
- Local golangci-lint 2.16.0 reports a Go 1.27.4 build. Go 1.27.3, Terraform 1.17.3 and the linter are available. Pulumi CLI, WireGuard tools and qrencode were absent. Neither phone nor namespace acceptance was run against this plan.

## Selected design rationale

Keep private keys in protected local CLI state and out of cloud provider metadata and state. The operator controls cloud deployment and SSH using the CLI's protected artifacts. Render shared cloud-init for a non-root user and pair Go and Terraform mock contracts with real evaluated plan comparisons. One authoritative local document and manual handoffs keep the first slice small. Treat real Crew HTTPS and phone activation as future operator acceptance with explicit prerequisites. There are no external dependency requests.



---

Snapshot file 00-overview.md

# Latchlane solo foundation

Status: Blocked

Planning draft. Implementation has not occurred. The source baseline is the initial README and MIT license at `f28afb7c0f12c0bfc206b08edf735135fa373058`. This is a new Go application, skill, DigitalOcean hub and CI workflow.

## Application context

Matt Spurlin confirmed on 2026-12-10 at 22:56 EST that there are no active users or backward compatibility requirements. His policy is no feature flags, recorded as `not-applicable`. Start with schema version 1 and introduce the feature directly.

```json
{
  "application_context": {
    "has_active_users": false,
    "backward_compatibility_required": false,
    "feature_flags": "not-applicable",
    "confirmation_digest": "9a4b89ab0a37a3ffc9b35a62cd29a088960742e4902351f603cc9cefa5eadf93",
    "confirmed_at": "2026-12-10T22:56:00-05:00"
  }
}
```

## Outcome and design

One person can establish a split-tunnel IPv4 WireGuard network and connect a phone following the setup skill. The default `10.231.77.0/24` overlay leaves the default route and resolver alone. A publicly reachable DigitalOcean hub at UDP 51820 forwards between owner-operated spokes. Spokes dial the hub and keep mappings alive every 25 seconds. Both documented applications of IaC use the same public inputs, bootstrap and output contract. Terraform is the interview default. The admin CLI owns protected desired state and key generation; the operator controls deployment.

```text
setup skill → interview → protected CLI state and public IaC inputs
                          → Terraform or Pulumi Go → shared cloud-init → hub
IaC public endpoint + CLI state → protected WireGuard configs / direct QR
                                         → hub and owner-operated spokes
```

The target repo has no runtime or conventions to preserve. Birbhomes provides the Go Pulumi, firewall ordering, encrypted backend and skill references. Crew's Terraform module shows provider locking and mock tests; its iOS app requires HTTPS and a ten-minute invitation. These repositories are reference-only. The quickstart recommends using an existing trusted HTTPS hostname that resolves to the Crew spoke's overlay IP. An unchanged public HTTPS endpoint remains a fallback, and its traffic follows the normal route. [Source record](research/brief.md), [verification evidence](research/evidence.md).

## Acceptance, scope and gates

- CLI initialization records every tier and creates keys only for solo. Solo peer creation, removal, listing, rendered configs and QR work through explicit noninteractive flags. Test private storage, secret redaction and real QR decoding.
- Both IaC paths match resources, inputs and validations, deploy identical cloud-init, and expose matching outputs. Both mock suites and the evaluated parity gate run in CI without cloud credentials. The skill requires explicit user authorization before a future apply.
- The phone acceptance procedure proves it can open and pair to Crew at a trusted HTTPS address over the tunnel. A simulated implementation release can verify the docs and local workflow without a real phone or hub. Live evidence belongs to a future operator run.
- Exclude family/team/company runtime, full tunnel, exit nodes, relay, STUN, peer-to-peer NAT traversal, hosted control plane, DNS, reverse proxy/private HTTPS hostname implementation, key rotation and automated backup, migration from existing VPNs, and edits in Crew/OpenPane. No live provisioning in research, implementation, review or CI.

Risk and readiness gates are split across the work packages. Before implementation completion, match pinned provider schemas, test invalid inputs and deployment parity, and exercise local state and QR. Before later deployment, the operator checks VPC and spoke route overlap, authorizes an actual provider plan and verifies console recovery. Before later private Crew acceptance, the operator supplies working HTTPS and the phone proves overlay routing. Those operator inputs and availability of simultaneous phone VPNs are non-blocking for implementation. No unresolved product decision needs Matt's input.

## Review record

See [selection record](research/decision.md) and [refinement dispositions](research/refinement/dispositions.md). All three independent proposals completed. This draft is the candidate entering constructive refinement. The exact refinement packet and its digest will be recorded at closure.

## Work packages

1. [CLI state and WireGuard](01-cli-state-and-wireguard.md) establishes the Go module, trust boundary, IP policy and CLI.
2. [DigitalOcean parity](02-digitalocean-parity.md) implements the shared IaC contract, both deployments and their tests.
3. [Skill, docs and verification](03-skill-docs-and-verification.md) integrates setup, the Crew acceptance runbook and CI.
4. [Execution handoff](04-execution-handoff.md) sequences commits, verification and review in a separate session.


---

Snapshot file 01-cli-state-and-wireguard.md

# 01 CLI state and WireGuard

Start from the README-only baseline. Add root `go.mod` and `go.sum` for `github.com/operatorworks/latchlane`, using `go 1.27.3` as the minimum and exact CI version, following the direct Go pin in birbhomes `infra/go.mod:3`. Proposed packages are `cmd/latchlane`, `internal/cli`, `internal/state`, `internal/overlay`, `internal/wgconfig`, and `internal/qr`. Keep the CLI entry point thin. Keep Bubble Tea, Lip Gloss and Huh in the CLI/QR layer. Use a Go QR encoder and `wgtypes.GeneratePrivateKey` or equivalent Curve25519 generation in Go. Target Linux and macOS admin hosts. The program has zero network side effects and no telemetry.

## CLI contract

Global `--state-dir ABSOLUTE_PATH` and `--non-interactive`. Standard output carries results. Standard error carries sanitized diagnostics and warnings. In script mode missing required fields fail without prompting. Huh prompts only from an explicitly interactive terminal without JSON. Define exit 0 for success, 2 for invalid input/usage, 1 for operational errors. JSON commands emit one JSON object on success. No raw secret artifacts on stdout, stderr, or JSON. Every subcommand accepts `--help`.

| Proposed command | Behavior |
| --- | --- |
| `init [--tier solo\|family\|team\|company] [--iac terraform\|pulumi] [--overlay-cidr CIDR] [--json]` | Records interview, with Terraform default. Defaults to solo on first non-interactive direct use and asks tier interactively on first use. Existing state supplies omitted tier, backend and overlay fields. Only solo initializes network state and generates hub keys. Repeat with identical options is idempotent. Reject conflicting state/tier/provider changes with a recovery hint. |
| `peer add NAME [--json]` | Allocates address and key pair once. Reject duplicate names case-insensitively, including retired names. |
| `peer remove NAME [--yes] [--json]` | Retires peer and atomically removes key from current state. Non-interactive mutation requires `--yes`. Emits reminder to deploy fresh hub config to revoke live access. |
| `peer list [--json]` | Lists active name, IPv4 address and public key, sorted by address. |
| `render hub [--json]` | Writes protected `rendered/wg0.conf`; only filename and revision on result. |
| `render peer NAME --endpoint IPV4:51820 [--json]` | Writes protected `rendered/peers/NAME.conf`, with same result shape. |
| `peer qr NAME --endpoint IPV4:51820 [--output ABSOLUTE_PATH]` | Renders in memory into an alternate-screen QR on an interactive terminal. Explicit file mode produces owner-only PNG without opening a viewer, and works without TTY. |
| `infra prepare --iac terraform\|pulumi --name NAME [--region REGION] --ssh-public-key-file PATH --admin-cidr CIDR [...] [--size SIZE] [--max-monthly-usd INTEGER] [--alert-email EMAIL] [--json]` | Implemented in package 02. Validates local inputs and writes only the provider-neutral public input file in the state tree. The selection must agree with recorded backend. Prints next-step identifiers and paths. Never shells out to an IaC tool. |

Use `netip.ParseAddrPort` and require IPv4 unicast and port 51820. Keep endpoint syntax validation distinct from the operator check that it is the deployed public IPv4. Standard documentation IPs are allowed for rendering-only rehearsal. Inject private fixtures directly into the renderer for namespace tests. No status or doctor subcommand in v1. Use sanitized `wg show wg0 latest-handshakes` on hosts in the runbook.

## State ownership

Default to `$XDG_STATE_HOME/latchlane` or `$HOME/.local/state/latchlane`, with one state root per network. Reject relative overrides and state roots below any Git checkout (including linked worktrees and real paths behind symlinks), even if ignored. Reject symlink targets, non-owner files, insecure existing modes, and unsafe name components. Anchor path operations at opened directories, use owner-only creation permissions, and refuse to replace files outside the owned tree. Limit stale-file cleanup to files owned by this program. Use a per-root advisory flock on an owner-only lock file and atomic same-directory file writes (create exclusive temp with correct mode, fsync, rename, sync directory). Hold the lock across read-modify-write and artifact creation. Avoid requiring root on the admin host. Protect the disk with OS encryption.

Use one authoritative `state.json` mode 0600 for schema_version 1, tier, iac, initialized_at, and, for solo only, an embedded network record (overlay CIDR, strictly increasing revision, hub key pair, active peers and retired names/addresses). This makes tier recording and key/address mutation one durable commit. Key material uses explicit types and a restricted persistence DTO. Build public result DTOs separately, with no secret field. Refuse malformed, inconsistent or unknown-schema state; preserve it for owner recovery. No legacy data or feature flags. Recompute public keys when validating state and cross-check unique keys and addresses. After a failed write, re-read revision before retry; use `peer list` to distinguish success from an interrupted response. Source of truth for leases is desired state, with no live reconciliation. Exports are revisioned snapshots; after any mutation render again before deployment. Do not automatically roll back to configs containing revoked peers.

## Overlay and routing

Default `10.231.77.0/24`. A small high 10/8 private network avoids known apartment, common home LAN and Docker ranges, k3s defaults, CGNAT and the listed DO region reserved ranges. RFC1918 can still collide with custom VPCs, broad enterprise routes and other VPNs. Benchmarking space 198.18/15 avoids the usual private ranges but has reserved semantics and may conflict with test/proxy networks. Check actual routes and DO VPC before enrollment. v1 is IPv4-only, including WireGuard endpoint and IaC outbound firewall.

Accept only canonical RFC1918 IPv4 CIDRs with /24–/29 prefix lengths. Reject bidirectional overlap with CGNAT 100.64/10 (including 100.83/16), 192.168/16, the apartment/common 10.0.0/24 and 10.0.1/24, 172.16/12 and k3s 10.42/16 and 10.43/16. An overlap check compares containment in both directions. Warn with conflicting local interface prefixes, and advise checking routing-table/VPN destinations not represented by assigned interfaces. Run the overlap check on init and infra prepare. Warn for all matching interface routes, including a previously configured Latchlane interface, so the operator can identify the source. If interface enumeration fails, report incomplete checks. Overlay becomes immutable on init. Reconfigure by starting a new state root and re-enrolling only after the old network is disabled.

Reserve subnet address, broadcast and first usable address for the hub. Assign the lowest unused address after the hub, excluding retired leases; error on exhaustion without committing. Retiring an address/name until the network is recreated prevents stale config confusion. Keep no removed keys in authoritative state; protected exports, backups and screenshots may still contain the old key. The runbook removes old local exports explicitly and treats copies as sensitive until revoked on the hub.

Hub `wg0.conf` uses hub first usable with overlay mask and ListenPort 51820, peer public keys and one unique /32 AllowedIPs per peer; no endpoints for roaming spokes. Each spoke has its own /32, the hub public key and endpoint, AllowedIPs equal to the overlay CIDR, PersistentKeepalive 25. No default route, DNS setting, IPv6 route, NAT, SaveConfig or client shell hooks. On the dedicated hub the firewall admits forwarded IPv4 only from wg0 to wg0 within the overlay, drops other forwarding and permits overlay input only to the hub overlay IP (except TCP/22). Cloud bootstrap installs this policy before enabling forwarding. See package 02.

## QR and test gates

Read the config into memory only; no QR temp file for terminal mode. Require real stdin/stdout TTYs, an alternate screen and enough rows/columns including quiet zone. On cancellation, interrupt, resize below usable size, normal exit or display error clear the alternate buffer and restore terminal state. Refuse fallback to scrollback or stream. Keep the agent transcript off the QR path: prompt user to invoke display directly and scan in official WireGuard app. Terminal recording, screen capture and copied data can still leak keys. For explicit PNG require a new owner-only file beneath state root, refuse overwrites and tell the owner where to delete it after scanning. Do not promise secure erasure from disk. Protect the canonical state to retain ability to regenerate configs. Never include actual keys in examples or checked-in golden files. Golden files use literal placeholders populated only in test memory.

Test deterministic rendering, order, exact route fields and no config injection; CIDR boundaries, allocation, retirement/exhaustion and masked addresses; permission/containment regressions (symlinks, symlinked ancestors, linked worktree, insecure preexisting files); duplicate/concurrent mutation, repeat init, malformed state, failed writes; typed JSON and simulated error paths with ephemeral key leakage assertions; decode in-memory and explicit PNG QR back to exact client config, test non-TTY denial and terminal cleanup. Run `go test -race ./internal/... ./cmd/latchlane`, `go vet ./internal/... ./cmd/latchlane` and `go build -o "$(mktemp -d)/latchlane" ./cmd/latchlane`. This package needs neither live WireGuard nor provider credentials.


---

Snapshot file 02-digitalocean-parity.md

# 02 DigitalOcean hub in Terraform and Pulumi Go

After the overlay and state contract land, build both paths together. New paths under `infra/digitalocean/`: `cloud-init.yaml.tmpl`, `bootstrap.go`, `pulumi/{Pulumi.yaml,main.go,main_test.go}`, `terraform/{versions.tf,variables.tf,main.tf,outputs.tf,.terraform-version,.terraform.lock.hcl,tests/hub.tftest.hcl}`, `testdata/`, and `README.md`. Reuse root Go module and `internal/overlay`. Add `internal/hubinputs` for the Go input type and validation shared by CLI and Pulumi. Borrow provider mock and validation patterns from birbhomes and Terraform pins and provider test patterns from Crew (see [brief](research/brief.md)). Keep the four core resources and alerts in both paths from the first integration commit.

## Inputs and handoff

The CLI generates `iac/inputs.tfvars.json` under the protected state root. Both tools consume the same flat JSON fields. Terraform reads it as `-var-file`; the Pulumi program reads the owner-provided absolute file path from `LATCHLANE_IAC_INPUTS`. Build the canonical file deterministically from typed flags. Reject invalid input without writing a new file or replacing the previous one. No API tokens or WireGuard keys in inputs, provider requests, state, or cloud-init. The only key in this contract is an SSH **public** key.

| Input | Constraint/default |
| --- | --- |
| `name` | Required, DNS-label shape, 3–41 characters, begins lowercase letter and ends alphanumeric. Use a distinct name per hub. |
| `region` | `nyc1`, `nyc2`, or `nyc3`. Default `nyc3`. |
| `size` | Default `s-1vcpu-2gb`. Slug syntax, then provider lookup validates exact slug, requested region, availability and at least 2048 MiB. |
| `max_monthly_usd` | Positive integer, default 20, upper bound 1000. Price must be positive and at most the cap, excluding taxes/egress. No backup surcharge because backups are disabled. |
| `admin_cidrs` | 1–32 distinct canonical public IPv4 /24–/32, with /32 recommended. Reject private, CGNAT, link-local, loopback, documentation, benchmarking, multicast and reserved blocks using shared denylist fixture. Reject any overlap with the denylist, including at prefix boundaries. Validate actual observed SSH egress separately before apply. |
| `ssh_public_key` | One canonical OpenSSH Ed25519 public key without options or comments. CLI parses and strips optional comment from the file. Direct IaC input requires exact canonical shape. Go checks with `ssh.ParseAuthorizedKey`, marshals canonical wire form and compares. Terraform validates base64 shape, exact length and fixed binary prefix expressed as base64, including partial boundary sextet. Reject off-type/truncated payloads, multiline, option-bearing and private keys. |
| `overlay_cidr` | Defaults to CLI default, package 01 policy. CLI handoff uses the exact initialized value. |
| `alert_email` | Empty omits both alerts. Otherwise one plain address validated by the same bounded ASCII rule in both paths and no display name or controls. |

Represent reserved CIDRs in one checked-in JSON policy file consumed by Go embed and HCL file reads. Use canonical mask checks and compare inclusive IPv4 start/end ranges in HCL. Convert the four decimal octets of cidrhost(prefix, 0) and cidrhost(prefix, -1) into numeric bounds. Guard all malformed inputs before using their values. Use common good/bad input fixtures from Go and Terraform. Normalize neither backend's invalid direct inputs silently. Keep size lookup in both tools (`getSizes`/`digitalocean_sizes` filtering by slug and region). Fail on errors, missing/multiple results, unavailable size or price guard violation. In Terraform place the price gate on a precondition on the tag (or equivalent first dependency), with SSH key depending on that gate and droplet/firewall depending on validated inputs; use no warning-only `check` for safety. Pulumi validates before any resource registration. Confirm provider schemas and metrics fields against checked-in pins through init/validate and mock fixtures.

## Resources and cloud-init

Use one Ubuntu 24.04 x64 Droplet with public IPv4, IPv6 disabled, monitoring enabled, no backups. Provision SSH key, dedicated tag, tag-bound cloud firewall, then Droplet after firewall via explicit dependency; attach SSH key fingerprint and tag. Cloud firewall has exactly public IPv4 UDP 51820 and IPv4 TCP 22 only from validated admin CIDRs. Outbound IPv4 TCP/UDP 1–65535 and ICMP allowed. Optional memory and disk alerts follow birbhomes metrics, 85% GreaterThan over 5m, tied only to this hub tag, with the configured recipient. Both tools must have equivalent resource dependencies and lifecycle policy. Keep replacement/destruction safeguards in the mandatory approval/documented plan inspection flow, using no divergent lifecycle flags. Inspect SSH access before changes and identify duplicate DO key ownership before applying. Never drive both tools against one hub. Provider switches require a separate state root and owner-led migration outside this chunk.

The parent `cloud-init.yaml.tmpl` is one literal template. Go embeds it in the adjacent `bootstrap.go`; Terraform reads it via `file("${path.module}/../cloud-init.yaml.tmpl")`. Both replace the same fixed literal tokens (SSH key, validated overlay CIDR and derived overlay hub IPv4) with the same validated values. Use YAML single quotes for the canonical public key and validated strings without quote characters. Compare resulting bytes. Bootstrap creates a locked `latchlane-admin` sudo user with only the authorized public key, disables root/password/keyboard-interactive SSH, checks sshd config and reloads, installs wireguard-tools, nftables and unattended-upgrades. Install the dedicated nftables table with an input hook restricting wg0 to the hub's overlay IPv4 (drop wg0 TCP 22 and all other wg0 destinations) and forward hook admitting only overlay source/destination with both interfaces wg0. Drop all other forwarded traffic and do no NAT. Enable nftables persistently and check rules before enabling IPv4 forwarding via managed sysctl. Cloud-init cannot bring up wg0 because it lacks the private key. Bootstrap script fails visibly on invalid config. Verify cloud-init completion, SSH access, correct nft rules/forwarding and actual VPC route overlap before installing wg0. Recovery uses provider console or known-good SSH path. Keep cloud-init bootstrap compatible with fresh dedicated Ubuntu hosts only.

## Outputs and parity gate

Both export exactly the following typed strings. Use decimal droplet ID and unchanged string firewall ID.

- `hub_public_ipv4`
- `hub_endpoint` as IPv4:51820
- `droplet_id`
- `firewall_id`
- `overlay_hub_address` as IPv4 without prefix

Add proposed `infra/digitalocean/parity_test.go`, enabled by `LATCHLANE_TERRAFORM_PARITY=1`. In that test, parse Terraform variable declarations and defaults using the HCL Go parser and exercise the actual Go input decoder/defaults against the same contract. Start `terraform test -json -verbose` for synthetic `parity_no_alerts` and `parity_with_alerts` mock plan runs and parse their `test_plan` records. A disposable Terraform 1.17.3 probe emitted `test_plan.resource_changes` and `test_plan.output_changes`. Compare those evaluated resources and exports with the actual Pulumi registration/exports captured by mocks, using deterministic fake IPv4, IDs and fingerprints. Distinguish data reads and provider registrations from managed resources. Normalize DO type names, sets and string/number representations at the comparison boundary. Fail for missing events, failed tests, new or missing managed resources, differences in alert count, output name/type/value, firewall intent, instance settings or the exact cloud-init byte sequence. Inspect tag/key/firewall-before-droplet dependencies in both IaC tests, separately from scalar comparisons. Read both engine results afresh in CI. Provider-native validation/precondition errors must be asserted by mock tests. Cover invalid budget, unavailable/wrong size, invalid SSH blob, open/noncanonical SSH CIDR and invalid overlay, plus both alert cases. Ensure test runner clears inherited provider credentials and uses mock provider in every run.

Run from repo root:

```sh
go test ./infra/digitalocean/...
terraform fmt -check -recursive infra/digitalocean/terraform
terraform -chdir=infra/digitalocean/terraform init -backend=false -input=false -lockfile=readonly
terraform -chdir=infra/digitalocean/terraform validate
terraform -chdir=infra/digitalocean/terraform test -no-color
LATCHLANE_TERRAFORM_PARITY=1 go test -count=1 ./infra/digitalocean/...
```

Pin Terraform 1.17.3 and DigitalOcean provider 2.109.0, matching Crew's verified local versions pattern. Generate the lock with hashes for Linux amd64, Darwin amd64 and Darwin arm64. Pin Pulumi SDK and provider versions after testing the bridged schema using the birbhomes version set as a starting point. Ordinary Go mock tests need no Pulumi CLI. Terraform init needs registry access or cache, with zero cloud credentials. Put Terraform test data dirs in disposable external directories in CI. Preview/apply and Pulumi CLI steps are operator-only, optional for implementation verification.

## Deployment state and approval

Doc both paths in adjacent steps. Use a versioned external deployment working copy made from tracked source at a pinned commit, preserving both Terraform and Pulumi relative paths and Go module files. Record the source SHA with the reviewed inputs and plan. Terraform uses the Terraform directory as its root. Initialize a dedicated local backend whose absolute state/backup and workspace dir live under 0700 external storage, use external TF_DATA_DIR and keep any saved plan alongside it mode 0600. Document local state as plaintext and use disk encryption or an encrypted backend with locking. For Pulumi set an external file backend URL, initialize a passphrase-secrets-provider stack, use an owner-only passphrase file outside git (supported passphrase-file environment input), and keep both the protected stack config and backend outside git. Keep the passphrase file separate from the backend and set `PULUMI_CONFIG_PASSPHRASE_FILE` to its path. The external working copy contains the stack settings generated by stack init. Pass `--stack` on each preview/update/output command. File backend encryption applies to secret values, and metadata still needs filesystem/disk protection. Supply DO credentials through a private environment or secure credential manager. Never include those values in args or snippets. Ignore accidental Terraform state, plan, vars and Pulumi local files as defense in depth and keep intentional lock files tracked.

Skill stops before any cloud apply, including replacements/destruction, until the user explicitly authorizes the specific reviewed plan/preview and cost. Implementation and automated tests never make a cloud write. After an authorized future run, read normalized outputs and hand the endpoint to package 01 render/QR. In a partial apply, retain state, inspect provider resources and reconcile; do not blindly run the other tool or retry destructive replacements.


---

Snapshot file 03-skill-docs-and-verification.md

# 03 Setup skill, quickstart and CI

Integrate after CLI and both mock-tested IaC paths are available. Changes are existing `README.md` and new `.agents/skills/latchlane-setup/SKILL.md`, `references/{interview,digitalocean,phone-and-crew}.md` inside the skill, `docs/solo-quickstart.md`, `.github/workflows/ci.yml`, `.golangci.yml`, and `.gitignore`. Add optional namespace test under `internal/wgconfig`. One skill owns interview and guided lifecycle. Follow birbhomes frontmatter/references conventions. Proposed frontmatter name `latchlane-setup`, description “Guide a user through choosing a Latchlane tier, setting up a solo WireGuard hub, and enrolling personal devices.”

## Skill and operator sequence

1. Ask who owns or uses the network. Record the selected tier in state using `init --non-interactive --tier … --iac … --json` (global flags may precede subcommand). For solo ask Terraform or Pulumi, default Terraform because it is installed on the reference box and both paths are equivalent. Non-solo interviews may record the default preference without setup. Use “Family is planned and this release only records your choice”, with equivalent Team and Company messages. Stop immediately on these tiers with no key generation, infrastructure input or provider operation. Solo means owner-controlled devices only.
2. Ask solo user for state location if they want an override, region, actual admin SSH egress CIDR(s), SSH public key location, price cap, optional alerts and alternate overlay if routes conflict. Check local interfaces, relevant VPN routes, target DO VPC and routes at spoke locations. Flag that mobile platforms can limit simultaneous VPN use and address coexistence alone does not prove simultaneous clients work. Check the phone's existing VPN settings. Record only state fields in package 01. Drive CLI using explicit flags, path-only outputs and public JSON. Never read state, configs or QR artifacts into the agent context.
3. Run `infra prepare` for chosen backend. Explain both paths side by side in the canonical IaC README. Use the versioned external deployment working copy and protected state from package 02 with explicit backend/stack selection and verified input path. Terraform previews with `terraform plan -input=false -var-file=ABSOLUTE_INPUTS -out=ABSOLUTE_PLAN`, applied only from that saved plan. Pulumi previews with `pulumi preview --diff --save-plan ABSOLUTE_PLAN` if supported by the pinned CLI; require a tested preview/apply plan binding before authorizing an agent-run Pulumi apply, otherwise have the owner run the reviewed preview/apply interactively. Restrict saved preview/plan permissions on either path. Present account, backend, resources/replacements, price and network exposure before asking for explicit authorization for the specific apply. Re-preview and reauthorize if input, target or plan changes. No infra CLI automation or apply during implementation.
4. After authorized future provisioning, wait for cloud-init, verify console recovery and host key through a trusted channel, inspect VPC route, forwarding and nftables rules. Obtain endpoint from Terraform/Pulumi output and compare overlay hub address with local state. Add phone and any Crew server as distinct peers and render hub and needed clients. Transfer config directly via SSH/SCP to a protected temporary file with umask 077, verify root-owned 0600 `/etc/wireguard/wg0.conf` with atomic installation and remove transfer staging. Enable/start `wg-quick@wg0` on the hub. For add/remove run a reviewed targeted runtime update via `wg syncconf wg0` with `wg-quick strip` input in a root-owned temporary directory at 0700 and a 0600 file, then remove it, update persistent config and verify live peer list. Avoid dumping wg conf. Report revocation complete only when the peer is absent both live and in the persisted configuration. During operator acceptance restart once and confirm the peer stays absent. On partial updates retain desired state and retry against the same revision. Keep the operator's SSH recovery path and avoid a rollback that revives revoked keys.
5. Ask user to display QR locally and scan into official WireGuard iOS or Android app while away from recording, or use the protected file mode. Activate the tunnel. Check newest handshake and hub/peer reachability with a known endpoint. Confirm normal internet remains direct. Test add, reload, revoke and verify that the removed peer loses access. Remove any temporary files/exports that contain configurations while protecting canonical state. On phone loss revoke and enroll under a fresh identity. Explicitly require authorization for any later cloud destroy. Disable tunnel/service before removing configuration; do not touch other VPNs.

## Connect your phone to Crew

Recommend using an existing trusted HTTPS hostname whose phone-side resolution is the Crew server's Latchlane overlay IP. Enroll the Crew host as a spoke. The existing HTTPS listener and host firewall must admit the phone on TCP 443 over the WireGuard interface. A hostname must match a certificate trusted by the phone. The Crew loopback gateway stays behind its existing HTTPS listener. Describe these as prerequisites supplied by the operator. This deliverable creates no DNS, proxy, hostname, certificate, Crew config or public ingress.

The second option is to retain an already-working public HTTPS Crew endpoint. The phone can use that address while the VPN is up, but public traffic still follows the phone's normal route and public exposure stays as before. This is a usability fallback. The preferred over-tunnel acceptance check is that the phone opens the Crew HTTPS server address with normal TLS validation, completes pairing with a fresh ten-minute invitation, and opens a Crew view, with the hostname resolving to the Crew overlay IP. Verify the working phone path using overlay-only reachability or correlated WireGuard/overlay-side evidence. With the phone tunnel disabled and no other route to that overlay endpoint, it must fail. Do not count the public fallback as over-tunnel acceptance. Invitation, keys and config never belong in screenshots, prompts or logs. Implementation tests use mocks/fixtures. The end-to-end phone procedure is a future operator acceptance check after separate authorization.

## Verification

CI on push and pull request on Ubuntu using minimum appropriate workflow permissions and pinned setup actions. A Go job runs Go 1.27.3, formatting, lint, vet and race tests. Pin golangci-lint v2.16.0, whose local build reports Go 1.27.4. A Terraform parity job pins Terraform 1.17.3, installs Go for the parity test, runs both mock paths and all IaC checks from package 02. Use dependency caches and isolated state dirs. No credentials, root, Pulumi CLI or network namespace support in required checks. Document installing the pinned compatible golangci-lint release (v2.16.0), v2 config with baseline `errcheck`, `govet`, `staticcheck` and `unused`. Do not use floating action, linter or provider versions.

From repo root, after both packages:

```sh
test -z "$(gofmt -l $(git ls-files '*.go'))"
go vet ./...
go test -race ./...
golangci-lint run ./...
git diff --check
```

Run package 02's exact Terraform/Go mock and parity commands in its job. Stage intended new Go files before the formatting gate, or pass the explicit Go source directories. Build CLI to a temporary path and rehearse docs with protected temporary state, no provider operation. Check README links, skill frontmatter, all four interview tier outcomes, backend selection and refusal to proceed to apply without explicit authorization, and no implied private HTTPS infrastructure. Verify no key-bearing files, configs, tfstate, plans or cache paths are staged.

Optional Linux integration command `LATCHLANE_WG_INTEGRATION=1 go test -run TestNamespaceHandshake -v ./internal/wgconfig`. Probe `ip`, `wg`, `wg-quick`, `nft`, `ping`, network namespaces and WireGuard capability. Cleanly skip with cause only for unmet tool/kernel/capability prerequisites. Once the probe succeeds, time-bound failures fail the test. Create isolated hub plus two spoke namespaces connected with veth, no real cloud or host routes; bring up real rendered configs, apply the hub policy, prove handshake and spoke-to-spoke route, prove non-overlay forwarding denied, remove a peer and prove revocation. Cleanup namespaces and protected artifacts on every exit. Fixture SSH public key and QR samples are synthetic, generated or placeholders. Use no checked-in private key literals.


---

Snapshot file 04-execution-handoff.md

# 04 Execution handoff

Use a separate fresh Codex CLI session in `/workspace/op-sessions/latchlane`. Check out or stay on `feat/solo-foundation`, confirm the planning commit and clean starting tree, and read all numbered files end to end before coding. Resolve any overview blocker before starting. Keep one implementation session, with three ordered package commits and one review-gauntlet cycle. Use no Fable or Astra models.

| Order | Work and boundary | Completion gate |
| --- | --- | --- |
| 1 | [CLI, state and WireGuard](01-cli-state-and-wireguard.md). Implement module, state/security, allocation, rendering, CLI and QR. Define the public IaC handoff interface and complete its producer when the shared validation lands in package 2. | Run package 1's race tests, vet and build. Exercise init → add/list → render/QR → remove in external temp state. |
| 2 | [DigitalOcean parity](02-digitalocean-parity.md). Implement public input builder, shared bootstrap, Terraform and Pulumi programs, validation, outputs and parity. | Run all package 2 commands. No credentialed provider calls. |
| 3 | [Skill, docs and verification](03-skill-docs-and-verification.md). Wire skill to actual CLI and both IaC paths, write quickstart and Crew notes, add CI and optional namespace integration. | Run all required package 3 and package 2 commands, dry rehearse both paths and record optional test availability. |

Commit as you go on the same branch. Complete each gate before moving to its consumers. Update docs and mocks together if the checked provider schema requires an adjustment. Keep terraform and Pulumi changes paired. Check that dry-run and test fixtures live outside the Git checkout or contain only safe synthetic public data. Never print or commit private keys. Never perform a live cloud apply.

## Definition of done

- Solo-interview users can create protected state, install rendered hub config after independently authorized provisioning, add/revoke peers and enroll a phone by QR. The three future tiers are recorded and stop cleanly.
- The two DigitalOcean paths match resource graph, input rules/defaults, bootstrap payload, firewall, optional alerts and outputs. Their mocks and drift gate pass without cloud authorization or Pulumi CLI.
- Full Go and Terraform CI commands pass, all expected files are committed, and the checkout is clean. The optional sandbox handshake result is recorded as pass or an explicit capability skip. The quickstart defines both genuine overlay HTTPS and the existing-public HTTPS fallback. Record phone/manual acceptance as pending future authorized operation if unavailable.
- Run `$review-gauntlet` after implementation with seats `opus,sol,grok` and `CLAUDE_CODE_OAUTH_TOKEN` unset. Keep the two prescribed review passes and verify their checkpoints. Keep all secret-bearing files out of artifacts. No Fable or Astra.
- After the review cycle, give Op the final SHA and verification results. Op opens the PR for Matt to review and merge. The implementation/review agent never opens a PR or merges.

Future work includes family/team/company provisioning, reverse proxy/private HTTPS provisioning, DNS, exit nodes, automated key rotation/backups and migrations of existing overlays. No changes to Crew, OpenPane or birbhomes.
