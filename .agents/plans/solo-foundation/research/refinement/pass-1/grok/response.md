The dual-path design can meet the hard constraints: CLI-owned keys, one shared cloud-init, Terraform and Pulumi Go at parity, and a solo-only interview. No architecture change is required. As written, a fresh implementer will freeze the wrong network, strand the hub, or stop on `Status: Blocked`. None of the findings need a new product decision from Matt.

## Coverage map

| Requirement | Plan | Acceptance | Coverage |
| --- | --- | --- | --- |
| Application context confirmed 2026-12-10T22:56:00-05:00; both booleans false; `feature_flags` `not-applicable` with the no-flags note; digest recorded | `00` Application context | Overview says no Matt decision remains | Digest and note are present. `Status: Blocked` contradicts that |
| Layout `cmd/latchlane`, `internal/*`, `infra/`, `.agents/skills/`, `docs/`, `.github/workflows/`; module `github.com/operatorworks/latchlane`; Go 1.27.3 | `01`, `02`, `03` | `go test` / `go build` of that module | Covered |
| Skill `.agents/skills/latchlane-setup` with frontmatter, `references/interview.md`; record solo/family/team/company; implement solo only; planned-tier messages; stop with no keys | `03` steps 1–2; `01` `init` | Four tier outcomes in the package 3 rehearsal | Behavior is specified. Step 1 writes state before overlay and state-dir are chosen |
| Charm CLI; scriptable flags and JSON; exit codes; `init`, peer add/remove/list/qr, `render`, `infra prepare`; no v1 doctor | `01` CLI contract | Temp-state rehearsal init → add/list → render/QR → remove | Command set covered. Public JSON fields needed for the later overlay compare are not defined |
| State outside git (XDG or absolute override); 0700/0600; flock; atomic replace; reject checkouts, symlinks, unsafe names; private keys out of stdout, JSON, logs, and git | `01` State ownership; `04` DoD | Permission, symlink, worktree, redaction, and failed-write tests | Covered |
| Phone and hub keys generated on the admin machine; terminal QR without scrollback; PNG only under the state root; cleanup of copies | `01` QR; `03` step 5 | In-memory and PNG decode tests; non-TTY denial | Display path covered. `peer remove` does not delete `rendered/peers/NAME.conf` |
| Both IaC paths: droplet, tag, SSH key, tag-bound firewall (UDP 51820 public, SSH from admin CIDRs, outbound allowed), optional alerts; same inputs and validation; one cloud-init; same five outputs | `02` | Mock tests plus `LATCHLANE_TERRAFORM_PARITY=1` byte and graph compare | Resource and output contract covered. Skill's Pulumi command does not pass that contract |
| Shared cloud-init: wireguard-tools, IPv4 forward, key-only SSH, unattended upgrades, nftables; no private keys in user-data; explicit auth before any apply; no live apply in CI | `02` bootstrap; `03` steps 3–4 | Cloud-init byte parity; skill rehearsal refuses apply | Authorization covered. Input-hook verdicts and sudo are underspecified |
| Pulumi mocks need no Pulumi CLI; Terraform 1.17.3 / provider 2.109.0 `fmt`, `validate`, mock tests; encrypted/outside-git state for both; `--iac` default Terraform | `02`, `03` | Package 2 command list; CI jobs | Covered, if the parity test skips when the env var is unset |
| Docs side by side; README, solo quickstart, Crew section; recommend overlay HTTPS; public endpoint is fallback; acceptance is over-tunnel only; no Crew/OpenPane edits | `03` Crew section; `02` README | Doc rehearsal and link check | Options, recommendation, and negative check are covered. Profile forbids `DNS=`, and the quickstart never says the phone will not learn the overlay address from the tunnel |
| Default `10.231.77.0/24` justified; configurable; IPv4-only; reject `100.64.0.0/10`; warn on local interfaces; avoid listed LANs, Docker, k3s, apartment, DO VPC | `01` Overlay | Allocation, retirement, exhaustion, overlap tests | Default, IPv4-only, CGNAT reject, and interface warning are covered. Extra hard rejects and RFC1918-only conflict with the required warn behavior and the VPC evidence |
| Hub `wg0`, listen 51820, keepalive 25, split tunnel, solo spoke-to-spoke and spoke-to-hub, no NAT/relay/STUN/DNS/exit | `01` routing; `02` nftables | Golden configs; optional namespace handshake | Routing intent covered. Host firewall verdicts are not |
| Golden configs, allocator, permissions, QR, optional namespace skip, `gofmt`/`vet`/`golangci-lint` 2.16.0, GitHub Actions | `01` gates; `03` Verification | Exact command lists | Covered |
| Non-goals: other tiers' runtime, proxy, DNS, exit nodes, key backup/rotation, migrations, hosted control plane, real provisioning | `00` gates; `04` future work | Skill stop and CI without credentials | Covered if non-solo state cannot reach `peer` or `infra prepare` |
| Handoff: same branch, read the plan, per-package gates, `$review-gauntlet` opus/sol/grok, token unset, no Fable/Astra, no PR/merge, no key material | `04` | DoD review cycle | Required handoff lines are present. "Resolve any overview blocker before starting" halts the session |
| One implementation session, Terraform not deferred, parity in the definition of done | `02`, `04` | Three commits then one gauntlet | Covered. DoD bullet 1 reads like a live apply and phone enrollment |

## Findings

### 1. Interview commits immutable state before the questions that choose it
**Priority:** blocking. **Class:** implementation gate.

**Plan:** `03` steps 1–2; `01` "`init`" and "Overlay becomes immutable on init."

**Evidence:** Step 1 records with `init --non-interactive --tier … --iac …` and does not pass `--state-dir` or `--overlay-cidr`. Step 2 then asks for the state-dir override and the alternate overlay. `01` says omitted fields are taken from existing state and conflicting overlay or tier changes are rejected. The only recovery is a new state root.

**Failure mode:** The skill writes the hub private key and `10.231.77.0/24` under the default XDG directory, then cannot apply the location or CIDR the user just chose. A non-solo record has the same premature default directory. `peer` and `infra prepare` are not specified to fail on `tier != solo`, so a later command can turn a recorded family choice into a real network.

**Correction:** Ask tier, backend, state directory, region, and overlay, and do the local-route and DO VPC checks, before any `init`. Call `init` once with the final flags. On a non-solo tier, stop after that write. Make `peer`, `render`, `qr`, and `infra prepare` exit 2 with the planned-tier message and no write when `tier != solo`.

### 2. The agent cannot compare the hub address without opening private state
**Priority:** blocking. **Class:** implementation gate.

**Plan:** `01` result rules; `03` step 4 ("compare overlay hub address with local state") and "Never read state, configs or QR artifacts into the agent context."

**Evidence:** `render` JSON returns only filename and revision. `peer list` returns name, address, and public key of peers. The hub address is not one of those peers. Init JSON fields are unnamed. `01` also sends overlap warnings only to stderr.

**Failure mode:** The skill either reads `state.json` (hub private key enters the transcript) or skips the required compare. An overlap warning on stderr is dropped by a JSON-only caller, so init proceeds on a conflicting route.

**Correction:** Define one public JSON object for `init` and `peer list`: `tier`, `iac`, `overlay_cidr`, `hub_overlay_address`, `revision`, `warnings`, and `peers` of `{name, address, public_key}`. Omit it on non-solo. No private-key field exists on any result DTO. The skill compares IaC `overlay_hub_address` to `hub_overlay_address` from that object.

### 3. The skill's Pulumi command does not pass the IaC contract
**Priority:** blocking. **Class:** implementation gate.

**Plan:** `02` "Inputs and handoff" and "Deployment state"; `03` step 3.

**Evidence:** Pulumi reads `LATCHLANE_IAC_INPUTS`. State lives in an external file backend with `PULUMI_CONFIG_PASSPHRASE_FILE`, `--stack`, and `--cwd` implied by `Pulumi.yaml` under `infra/digitalocean/pulumi`. The skill's only Pulumi line is `pulumi preview --diff --save-plan ABSOLUTE_PLAN`. Terraform in the same step has `-var-file` and `-out`. Output names are defined only in `02`.

**Failure mode:** Preview and a later apply run with empty inputs, the wrong directory, or no passphrase. The agent invents output names and the endpoint written into the phone config is not `hub_endpoint`.

**Correction:** Put the full operator command in `03`, using only environment and paths from `02`: external full-module checkout, `LATCHLANE_IAC_INPUTS`, passphrase file, file backend URL, `--cwd …/infra/digitalocean/pulumi`, `--stack`, and `--save-plan`. Read `hub_endpoint` and `overlay_hub_address` with `terraform output -raw` and `pulumi stack output`. Keep apply behind a new authorization of that saved plan.

### 4. Host firewall verdicts can lock the new droplet or leave forwarding open
**Priority:** blocking. **Class:** implementation gate.

**Plan:** `01` "permits overlay input only to the hub overlay IP (except TCP/22)"; `02` bootstrap nftables paragraph.

**Evidence:** The input side is "an input hook restricting wg0" plus two drops. The forward side "admits only" wg0-to-wg0 overlay traffic and drops everything else. Ubuntu 24.04's default forward policy becomes a working forward path once `ip_forward` is set. An input base chain with policy drop and no public accepts drops SSH and UDP 51820 before cloud-init recovery.

**Failure mode:** The hub is reachable only from the provider console, or spoke-to-spoke traffic escapes the overlay. Parity still passes because both sides emit the same wrong rules.

**Correction:** Specify one ruleset in the shared template. Input base chain policy accept; on `iifname "wg0"` drop TCP/22 and drop IPv4 destinations other than the hub overlay address. Forward base chain policy drop; accept only `iifname "wg0"` `oifname "wg0"` with both addresses inside the overlay. No NAT. Enable this table and fail the boot script if `nft` rejects it, and only then set `net.ipv4.ip_forward=1`. The optional namespace test already has a place to prove spoke-to-spoke works and non-overlay forwarding does not.

### 5. The hub admin user cannot run the documented install
**Priority:** blocking. **Class:** implementation gate.

**Plan:** `02` "locked `latchlane-admin` sudo user"; `03` step 4 SCP, root-owned `/etc/wireguard/wg0.conf`, and `wg-quick@wg0`.

**Evidence:** Root SSH and password auth are disabled. The skill requires a root-owned install and `sudo` for `wg-quick` and `wg syncconf`. The sudoers rule and the SSH user name are not stated. Ubuntu's default `%sudo` rule asks for a password; a locked password makes `sudo` fail.

**Failure mode:** Cloud-init succeeds and the operator still cannot install `wg0.conf`. The skill SSHes as root and is refused.

**Correction:** In the shared cloud-init, create `latchlane-admin` with `lock_passwd: true`, the single Ed25519 key, and `sudo: ALL=(ALL) NOPASSWD:ALL`. The skill connects as `latchlane-admin` and uses `sudo -n` for the atomic install, `wg-quick`, and `wg syncconf`. If `sudo -n` fails, stop; the recovery path remains the provider console.

### 6. Handoff tells the implementer to stop
**Priority:** blocking. **Class:** implementation gate. There is no product blocker.

**Plan:** `00` `Status: Blocked`; `04` "Resolve any overview blocker before starting."

**Evidence:** The same overview says the application context is confirmed and "No unresolved product decision needs Matt's input." VPC overlap, phone VPN limits, and live Crew HTTPS are described as later operator checks. No blocking question is listed. The user required this plan not be left blocked on application context.

**Failure mode:** The implementation session treats the overview as a halt and does not start package 1.

**Correction:** After the corrections above, set `Status: Ready`. Delete the pre-start halt. Add an open-questions section with zero blocking items. Keep VPC overlap, simultaneous phone VPNs, a real Pulumi CLI plan binding, and live Crew pairing as non-blocking operator checks outside this session.

### 7. Overlay policy rejects space the operator needs when the DO VPC overlaps the default
**Priority:** improvement. **Class:** implementation gate.

**Plan:** `01` "Accept only canonical RFC1918" and the reject list.

**Evidence:** The request requires a hard reject of `100.64.0.0/10` and warnings for local-interface overlap, and it allows a `198.18.0.0/15` choice. The added verification says a high `10/8` `/24` can still collide with the account VPC. The plan hard-rejects all of `192.168.0.0/16` and `172.16.0.0/12` and every non-RFC1918 prefix, so the documented escape is invalid config.

**Failure mode:** Pre-init VPC check fails for `10.231.77.0/24`, and every alternate the validator accepts is another `10/8` block with the same collision class.

**Correction:** Keep default `10.231.77.0/24` and prefix limits `/24`–`/29`. Hard-reject non-canonical input, IPv6, and any overlap with `100.64.0.0/10`. Warn, and do not fail, on `192.168.0.0/16`, `10.0.0.0/24`, `10.0.1.0/24`, `172.16.0.0/12`, `10.42.0.0/16`, `10.43.0.0/16`, the documented DO reserved ranges, and local interface routes. Also accept a `/24` inside `198.18.0.0/15` as the explicit VPC escape. Put warnings in the public JSON from finding 2.

### 8. Quickstart can satisfy Crew acceptance only by adding DNS
**Priority:** improvement. **Class:** implementation gate. Live phone proof stays a later operator check.

**Plan:** `01` "No … DNS setting"; `03` "Connect your phone to Crew."

**Evidence:** The recommended check needs the phone to resolve a trusted hostname to the Crew spoke's overlay address, then fail that path with the tunnel down. The rendered profile has no `DNS=` line, and this chunk must not add a DNS server. iOS will not use a hosts file.

**Failure mode:** The quickstart adds `DNS=` or a resolver so the check can pass, which breaks the IPv4-only no-DNS decision. Or it calls the public HTTPS fallback a tunnel success.

**Correction:** State in `docs/solo-quickstart.md` that the profile leaves the phone resolver unchanged, that overlay resolution is an operator-supplied prerequisite, and that the public endpoint remains the fallback and does not count as the over-tunnel check.

### 9. Definition of done reads as a live deployment
**Priority:** improvement. **Class:** implementation gate.

**Plan:** `04` Definition of done, first and third bullets; `00` splits implementation, later deployment, and later Crew acceptance.

**Evidence:** DoD says a user can install a rendered hub config after provisioning and enroll a phone, in the same list as "never perform a live cloud apply" and "record phone acceptance as pending."

**Failure mode:** The session applies a droplet or treats a missing phone as a failed gate.

**Correction:** Split the DoD into this session's gates (tests, parity, docs, skill refusal, clean tree, gauntlet) and later operator checks (authorized apply, console recovery, QR enrollment, Crew over-tunnel proof).

### 10. Revocation leaves a private-key file on disk
**Priority:** improvement. **Class:** implementation gate.

**Plan:** `01` `peer remove`; `03` step 5 cleanup sentence.

**Evidence:** Remove drops the key from `state.json` and tells the operator to refresh the hub. Rendered configs are "revisioned snapshots." QR PNG is create-exclusive, but nothing deletes `rendered/peers/NAME.conf`. The runbook says to remove exports without naming that path.

**Failure mode:** The retired phone key remains in a 0600 file under the state root after a successful revoke.

**Correction:** `peer remove` atomically deletes `rendered/peers/NAME.conf` when it is a regular file owned by this program inside the state root, and the hub render is stale until the next `render hub`. Leave `state.json` intact so the config can be rebuilt for active peers.

### 11. Parity and the Pulumi module will not build the way the layout is described
**Priority:** improvement. **Class:** implementation gate.

**Plan:** `02` `parity_test.go` and "Reuse root Go module"; `04` package 2 gate.

**Evidence:** The parity test is "enabled by" `LATCHLANE_TERRAFORM_PARITY=1`, while package 3's Go job runs `go test -race ./...` with the variable unset. Pulumi code imports `internal/hubinputs` and `internal/overlay`. Birbhomes keeps a separate `infra/go.mod` beside `Pulumi.yaml`; a second module cannot import the root `internal/` tree. `//go:embed` of `cloud-init.yaml.tmpl` works only from `bootstrap.go` beside that file. Terraform reads `../cloud-init.yaml.tmpl`.

**Failure mode:** The Go CI job fails or skips parity unintentionally. A nested `pulumi/go.mod` duplicates validation and the two paths drift. A partial deploy copy breaks `internal` imports or the template path.

**Correction:** Skip the parity test unless `LATCHLANE_TERRAFORM_PARITY=1`; the Terraform CI job sets it and runs the package 2 command list. Keep one root `go.mod` and no `infra/digitalocean/pulumi/go.mod`. The external deploy copy is a full checkout of a pinned commit so the parent template path and `internal` imports both resolve.
