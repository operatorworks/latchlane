# Review: solo-foundation implementation plan

## Coverage map

| Requirement | Plan location | Acceptance criterion | Status |
|---|---|---|---|
| App context JSON, digest, no-flags note | 00 §Application context | JSON block present; text says "no feature flags" | Partial. The digest can't be checked because plan-format.md is not in the packet. |
| Plan not Blocked on app context; Status reported | 00 header | `Status: Ready` | **Gap** (F1) |
| Plan file set: 00, work files, NN-handoff, research brief/decision/proposals/refinement/dispositions | 00 links | All files exist and are linked | Partial. `proposals/` is never referenced, and the refinement digest is "recorded at closure". |
| Layout and module path | 01, 02, 03 intros | Paths enumerated | Covered |
| Skill convention (frontmatter, references/) | 03 intro | Frontmatter check | Covered. The check is manual (F7). |
| Interview: four tiers, record format, messages for unimplemented tiers | 01 state.json; 03 step 1 | "All four tier outcomes" checked | Partial. Team/Company wording isn't fixed, the CLI-side message is unspecified, and the tier default contradicts itself (F4). |
| Charm CLI, command set, non-interactive use, `--json` | 01 CLI contract | Race tests, build, rehearsal | Covered, with contradictions (F4) |
| State outside git, 0600/0700 | 01 §State ownership | Permission and containment tests | Covered |
| Admin-side keygen, QR hygiene, local-copy cleanup | 01 §QR; 03 step 5 | QR decode and non-TTY denial tests | Covered. The package-1 gate assumes a TTY (F4). |
| Default CIDR with justification, allocator, reject/warn rules | 01 §Overlay | Boundary and allocation tests | Covered. Hard rejects go beyond what was asked (F9). |
| IPv6 decision | 01, 02 | IPv4-only stated | Covered |
| Hub wg0, forwarding, nftables, peer↔peer | 01 §Overlay; 02 §cloud-init | Namespace test (optional) | Covered. Ruleset ownership is ambiguous (F5). |
| Terraform + Pulumi parity: resources, inputs, validation, cloud-init, outputs | 02 | Parity test, mock tests | Partial. The parity test can't reach the Pulumi program (F2), and validation parity has no mechanism (F3). |
| Docs show both IaC paths side by side | 02 §Deployment; 03 step 3 | — | Partial. Only the IaC README is covered; the quickstart is not (F6). |
| `--iac` flag, interview asks, stated default | 01 init/infra prepare; 03 step 1 | — | Covered (Terraform default) |
| CI runs both toolchains | 03 §Verification | Workflow jobs | Covered |
| Encrypted / outside-git state for both tools | 02 §Deployment state | — | Covered |
| Pulumi CLI steps optional | 02, 03 | — | Covered. The Pulumi apply path is left conditional (F6). |
| Explicit authorization before apply | 02, 03 step 3 | Refusal check | Covered (manual check) |
| README, solo quickstart, "Connect your phone to Crew" section | 03 | — | Partial. The section location isn't pinned and the recommended option's prerequisites are vague (F6). |
| Crew acceptance check | 03 §Crew | Over-tunnel check plus tunnel-off failure | Covered |
| Tests: golden files, allocation, permissions/secrets, QR, namespace | 01, 03 | Listed | Covered |
| Exact commands, lint config, CI file | 01, 02, 03 | Listed | Covered. The gofmt gate is fragile (F8). |
| Non-goals | 00 | — | Covered |
| One session, ordered packages | 04 | Package gates | Covered. `.gitignore` lands too late (F8). |
| Parity in definition of done | 04 DoD | — | Covered |
| Handoff items (branch, read plan, verify, gauntlet seats, token unset, no Fable/Astra, no PR/merge, no keys) | 04 | — | Partial. Push behavior is unstated and "two prescribed review passes" has no source (F10). |
| Open questions classified blocking/non-blocking | 00 §gates paragraph | — | Partial. There is prose but no classified list (F1). |
| Security model / threat notes | Scattered across 01–03 | — | Partial. No consolidated section (F11). |

## Findings

**Implementation gates:** F1 and F2. **Product blockers:** none. F6, F9 and the region/size items in F12 are non-blocking product choices.

**F1: Blocking (closure gate).** 00 header and 04 intro.
- **Evidence:** `Status: Blocked`, "draft… entering constructive refinement", and the handoff line "Resolve any overview blocker before starting". The request says not to leave the plan Blocked and to report whether Status is Ready.
- **Failure mode:** The implementer either stops or invents a resolution. It cannot ask Matt.
- **Correction:**
  - Close refinement, record the packet digest, and set `Status: Ready`.
  - Add an explicit open-questions list. Blocking: none. Non-blocking: actual DO VPC/route overlap, simultaneous phone VPNs, the operator's Crew hostname and certificate, and the region/size defaults.
  - Recompute the digest per plan-format.md.
  - Replace the handoff line with: "If Status ≠ Ready, stop and report to Op."

**F2: Blocking (interface).** 02 file list and §Parity gate.
- **Evidence:** The Pulumi logic lives in `pulumi/main.go`, which is `package main`. `parity_test.go` sits in `infra/digitalocean` and must "capture the actual Pulumi registration/exports". Go cannot import `package main`.
- **Failure mode:** The mandatory CI parity gate can't be built as specified. The implementer may duplicate the program inside the test, which defeats the drift check.
- **Correction:**
  - Put the program in an importable package, for example `infra/digitalocean/hub`, exposing `Program(hubinputs.Inputs) pulumi.RunFunc` and output-name constants.
  - Keep `main.go` thin: read `LATCHLANE_IAC_INPUTS`, decode via `hubinputs`, call `Program`.
  - Have both `main_test.go` and the parity test call `Program` under `pulumi.RunWithMocks`.
  - When `LATCHLANE_TERRAFORM_PARITY=1`, the test must fail, not skip, if `terraform` is missing or is not 1.17.3.

**F3: Improvement (validation parity mechanism).** 02 §Inputs.
- **Evidence:** "One checked-in JSON policy file consumed by Go embed and HCL" doesn't give a location. `go:embed` only reaches files in the embedding package's directory or below. Package 01 needs the overlay denylist before package 02 lands. "Common good/bad fixtures from Go and Terraform" has no mechanism, and `.tftest.hcl` run blocks are static.
- **Failure mode:** The denylist gets hardcoded in package 01 and copied in HCL, or fixtures get hand-duplicated. Validation then drifts without any test catching it.
- **Correction:**
  - Create `internal/netpolicy/reserved.json` in package 01, embedded by `internal/netpolicy` and used by both `overlay` and `hubinputs`.
  - Terraform reads it via `${path.module}/../../../internal/netpolicy/reserved.json`.
  - Put fixtures in `infra/digitalocean/testdata/inputs/{valid,invalid}/*.json`.
  - The parity test generates a temporary `.tftest.hcl` with one `run` per fixture (`expect_failures` for invalid ones) and runs it via `-test-directory`. The Go mock tests iterate the same files.

**F4: Improvement (CLI contract consistency).** 01 §CLI contract and 04 row 1.
- **Evidence:**
  - Two rules conflict: `init` "defaults to solo on first non-interactive direct use", but "in script mode missing required fields fail without prompting".
  - Only the skill emits the non-solo message.
  - Peer-name rules are "unsafe components" only.
  - The package-1 gate says "render/QR", but QR terminal mode refuses without a TTY, which a Codex session doesn't have.
- **Correction:**
  - Non-interactive `init` without `--tier` exits 2.
  - Define exact constants for the "planned, only recorded" messages for family, team and company. The CLI prints them, `--json` returns them, and the skill quotes the same constants.
  - Peer names match `^[a-z0-9][a-z0-9-]{0,14}$`, so a rendered file also works as a wg-quick interface name on a Linux Crew spoke.
  - Define a JSON error object on stderr when `--json` is set.
  - The package-1 gate exercises QR via `--output` PNG plus decode, and covers the TTY path with a pty-backed unit test.

**F5: Improvement (nftables ownership and lockout safety).** 01 §Overlay, 02 §cloud-init, 03 namespace test.
- **Evidence:** The policy is described in 01, says "see package 02", is installed by cloud-init, and is applied separately by the namespace test in `internal/wgconfig`. Nothing defines a base-chain policy. In nftables, a drop in any base chain is final.
- **Failure mode:** The test ruleset is a second copy that can drift. Alternatively, an implementer writes `policy drop` on the input hook and blocks public SSH and UDP 51820 on a host that's never live-tested.
- **Correction:**
  - The ruleset exists only as a `write_files` entry in the shared cloud-init template.
  - The namespace test renders cloud-init and extracts that entry. Move the test where it can import `infra/digitalocean`, e.g. `internal/e2e`.
  - Specify input and forward chains with `policy accept`. Rules match `iifname "wg0"` (input: accept to hub overlay IP except tcp/22, drop the rest). For forward: accept wg0→wg0 overlay↔overlay, drop any other forward.
  - Add a mock or golden test asserting the rendered ruleset text.

**F6: Improvement (Pulumi apply and Crew docs).** 02 §Deployment state, 03 steps 3 and §Crew.
- **Evidence:**
  - Pulumi saved plans are "if supported by the pinned CLI". Plans are experimental and the CLI is absent, so the implementer can't test it.
  - The recommended option uses "an existing trusted HTTPS hostname… resolving to the overlay IP" with no DNS server. Crew's existing Caddy hostname resolves publicly and gets its certificate over the public path (crew deploy/vm/README.md:196–200).
  - The location of the "Connect your phone to Crew" section isn't pinned.
- **Correction:**
  - **Pulumi apply:** Decide now that the owner runs `pulumi preview --diff` then `pulumi up` interactively, and the skill never runs a Pulumi apply. Terraform keeps saved-plan apply. Document this asymmetry beside the parity docs.
  - **Working copy:** Specify `git archive <sha> | tar -x -C DIR` for the external working copy.
  - **Section location:** Pin `## Connect your phone to Crew` in `docs/solo-quickstart.md`, linked from README and `references/phone-and-crew.md`.
  - **Recommended option, stated plainly:**
    - Use a separate hostname with a public A record pointing to the Crew overlay IP.
    - Obtain the certificate via DNS-01, because HTTP-01 can't reach the overlay.
    - The HTTPS listener must accept on wg0.
    - Some resolvers or routers drop private-IP answers (rebinding protection).
  - **Quickstart:** Show both IaC paths side by side, or link the README section.

**F7: Improvement (automate the manual checks).** 03 §Verification.
- **Evidence:** "Check skill frontmatter, all four tier outcomes, refusal to apply" is manual.
- **Failure mode:** The skill drifts from the CLI flags it drives.
- **Correction:** Add a Go test that:
  - parses SKILL.md frontmatter;
  - extracts every `latchlane …` invocation from the skill and references and parses it against the CLI command tree;
  - asserts the tier messages equal the CLI constants.

**F8: Improvement (sequencing and gate hygiene).** 02 commands, 03 `.gitignore` and gofmt gate.
- **Evidence:** Package 02 runs `terraform -chdir=… init` in-repo, which creates `.terraform/` with provider binaries. `.gitignore` only arrives in package 03. Also, `gofmt -l $(git ls-files '*.go')` skips untracked files and reads stdin if the list is empty.
- **Correction:**
  - Add `.gitignore` in package 01, covering `.terraform/`, `*.tfstate*`, `*.tfplan`, `*.tfvars.json`, and `Pulumi.*.yaml` except `Pulumi.yaml`.
  - Set `TF_DATA_DIR=$(mktemp -d)` in package 02's local commands as well as in CI.
  - Use `test -z "$(gofmt -l cmd internal infra)"`.

**F9: Improvement (product deviation, non-blocking).** 01 §Overlay.
- **Evidence:** Two parts of the requirement:
  - **Validation:** reject overlap with 100.64/10 (NetBird/Tailscale) and warn on local-interface overlap.
  - **Default:** avoid the other listed ranges.
- **Deviation:** The plan hard-rejects all of 192.168/16, 172.16/12, k3s and 10.0.0–1/24, and caps prefixes at /24–/29. The request's example included a /16.
- **Correction:** Hard-reject only 100.64/10, non-RFC1918 and non-canonical CIDRs, and enforce size bounds. That is the shared policy, so HCL parity stays simple. The known-conflict list becomes CLI warnings. Alternatively, record the stricter rule as an explicit assumption in the open-questions list.

**F10: Improvement (handoff gaps).** 04.
- **Evidence:**
  - Op must open a PR from a remote branch, but the handoff never says to push.
  - "Keep the two prescribed review passes" has no source in the packet; the request asks for one review-gauntlet cycle.
- **Correction:**
  - Add: "push `feat/solo-foundation` after the gauntlet; never push main."
  - Replace the two-pass sentence with "follow $review-gauntlet as written; one cycle."

**F11: Improvement (security documentation).** Plan-wide.
- **Evidence:** The request says to "decide and document" the security model. The notes are spread across three files and no repo doc carries them.
- **Correction:** Add `docs/security.md` in package 03. Cover the key lifecycle, what is logged, QR hygiene, firewall exposure, the SSH/overlay-22 policy, plaintext Terraform state, and revocation semantics. Link it from README.

**F12: Improvement (session sizing and defaults).** 01 §State, 02 inputs.
- **Session sizing:** To keep the work to one session:
  - Use `os.Root` (Go ≥1.24) for anchored file operations.
  - Detect Git checkouts by walking parents of `filepath.EvalSymlinks(root)` for a `.git` file or directory. This also covers linked worktrees and avoids running `git`.
- **Defaults (non-blocking product choices):** The NYC-only region allow-list and the ≥2 GiB size floor are carried over from birbhomes' NetBird host. Either record them as assumptions, or allow a checked-in DO region list with a 1 GiB floor and a `s-1vcpu-1gb` default. The size lookup still enforces availability.

## Evidence gaps (not invented)
- plan-format.md, so the digest and Status rules can't be verified.
- The review-gauntlet skill text.
- The contents of `research/proposals`.
- The Pulumi SDK/provider version set from birbhomes `go.mod`.
- Whether the Pulumi Go language host builds `infra/digitalocean/pulumi` against the root `go.mod`. This is likely but should be confirmed by `go build`.
