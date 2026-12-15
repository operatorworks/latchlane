I found 12 material findings in the plan; 2 are blocking. I read source at `53ddce1` to check them and changed nothing in the checkout. Nothing was delegated.

**Claims that check out:**
- `internal/cli/infra.go` writes the inputs file with `encoding/json` v1, so an unset `extra_tags` slice would be written as `null`.
- `Decode` uses json/v2 and rejects `null`.
- The pinned Pulumi SDK v4.81.0 has `LookupDroplet` with `LookupDropletArgs.Id *int`, and the result includes `Status`, `Ipv4Address`, `Backups` and `Tags`.
- `TestTerraformParity` skips anything that isn't a managed resource.
- `wgconfig.Hub` has no revision marker and no hooks.
- The cloud-init template has the full-sudo grant, `flush ruleset` and a forward `policy drop`.
- `docs/solo-quickstart.md:41` uses `sudo -n true`.

## Findings

**1. Blocking: new hubs have no owner bootstrap identity (requirement 4).**
- **Location:** 02 "Privilege boundary" and "Owner installer and shared cloud-init"; 01 contract table.
- **Evidence:** New mode has one SSH identity, `ssh_public_key`. `deploy.go` registers it with DigitalOcean (which puts it on root) and the template gives it to `latchlane-admin`. The plan removes `NOPASSWD:ALL`, keeps `disable_root` and `PermitRootLogin no`, and says a deployed host "needs the same separately approved installer" run by the owner over SSH.
- **Failure mode:** On a new hub, nobody can run `install.sh`, upgrade, recover or roll back. The routine key now only reaches the wrapper verbs, and root is closed. Requirement 4's "bootstrap privilege is owner-only, distinct from routine admin" is unmet on this path.
- **Correction:** Add a new-mode-only `owner_ssh_public_key` input to Go, Terraform and the fixtures. It is rejected in existing mode and must differ from `ssh_public_key`. Cloud-init creates a separate locked-password owner account that has the owner key and full sudo. `latchlane-admin` gets only the wrapper verbs.
  - Acceptance: parity fixture plus a VM test where the owner identity can reach `sudo -l` with full privileges and the admin identity cannot.
  - Alternative: if the user rejects a new input, write the console break-glass procedure into the plan explicitly. Note that it is weak, because the droplet console is refused when root login is off.

**2. Blocking: the "read-only" preflight contains mutations (requirement 3).**
- **Location:** 02 "Read-only preflight before any mutation" (SSH gate and required checks).
- **Evidence:**
  - The same section says "Trigger owner-approved safe deploy verification." A website deploy writes to the host.
  - The iptables backend probe doesn't say how it avoids loading modules. Running `iptables-legacy -L`/`-S` on a host without legacy tables loads `ip_tables`/`iptable_filter` and creates legacy tables. `modprobe wireguard` loads a module.
- **Failure mode:** The required "read-only before any mutation" guarantee is broken. Creating mixed legacy/nft state can change how Docker or UFW behave later.
- **Correction:**
  - Move deploy proof into its own gated step after preflight and before SSH hardening, recorded as a mutation that redeploys the current revision.
  - Probe the backend without side effects: `/proc/net/ip_tables_names` and `/proc/modules` first, then `iptables-nft-save`/`nft list ruleset`. Call legacy tools only if those tables already exist. Use `modinfo` or `/sys/module`, never `modprobe`.
  - Acceptance: a test asserts the fixed SSH command allowlist contains no mutating binaries or flags. A VM check shows `/proc/modules` and the table lists are identical before and after preflight.

**3. Improvement: check the likely forwarding blocker first (requirement 3 / outcome).**
- **Location:** 04 work order; 02 "Dedicated nftables policy".
- **Evidence:** Docker's iptables backend usually sets filter `FORWARD` to `policy DROP`, and UFW's default is DROP. The relayed Deck→Spark path is a wg0→wg0 forward. An accept in `inet latchlane` cannot override that drop, and the plan correctly forbids `DOCKER-USER` and daemon changes.
- **Failure mode:** Packages C and D get built and VM-tested, then live preflight on the Docker website host blocks the core outcome.
- **Correction:** Make a minimal owner-run read-only probe (forward-hook chains, policies and backend, and the input policy on the public interface for UDP 51820) the first gate after package A. Record a viable/blocked decision before starting C/D. If blocked, raise the "another host or scope change" decision then, not after implementation.

**4. Improvement: a stale hub config can re-admit a revoked peer.**
- **Location:** 02 "Privilege boundary and config lifecycle" (stale candidate / revocation).
- **Evidence:** `wgconfig.Hub` output carries no revision, and the wrapper accepts any valid file with the pinned hub key. The plan relies on "operator sequencing."
- **Failure mode:** An old rendered file left in staging or a backup gets installed and silently restores a retired peer. Success criterion "never restore revoked access" fails.
- **Correction:** On every committed install, the wrapper appends removed peer public keys to a root-owned `/etc/latchlane/revoked-peers`. It rejects any candidate containing one, with a safe reason code. Clearing it is owner-only. This adds no new protocol, and peer keys are freshly generated so there are no false positives.
  - Acceptance: a unit test where an install that removes a peer, followed by reinstalling the old file, is rejected.

**5. Improvement: the firewall "UDP 51820 covered" check is undefined (requirement 2).**
- **Location:** 01 "Existing cloud firewall: operator-owned prerequisite".
- **Evidence:** It says "Inspect IPv4 UDP source coverage" but never states the required source. DigitalOcean rule sources can also be droplet IDs, tags or load balancers, and the ports field can be `"0"` (all) or a range.
- **Failure mode:** A rule limited to the home egress address counts as "covered." That takes the zero-write path, and the outside-home Deck can't handshake.
- **Correction:** Define covered as: an applicable firewall has an inbound `udp` rule whose ports equal `51820`, a range containing it, or `"0"`/all, and whose `sources.addresses` includes `<IP_OR_RANGE>`. Narrower sources count as missing and go to the approved additive step.
  - Acceptance: fixture cases for an exact port, a containing range, all ports, a home-only source and a tag-only source.

**6. Improvement: the "explicit stop on mode switch" has no mechanism.**
- **Location:** 01 last paragraph; 04 work order.
- **Evidence:** The plan forbids protection workarounds and adds no guard. An existing-mode plan against new-mode state will simply propose deleting everything, and `terraform test` can't show "an explicit stop."
- **Failure mode:** An acceptance item can't be satisfied, or gets claimed without evidence.
- **Correction:** Make it a documented gate before any apply. Abort if `terraform show -json` has any `delete`/`replace` in `resource_changes`, or if `pulumi preview --json` has any delete/replace step. Remove the claim from the offline test list and add the gate to 04's apply approval evidence.

**7. Improvement: Terraform parity mechanics are underspecified (requirement 1).**
- **Location:** 01 "Behavioral tests and parity".
- **Evidence:**
  - `checkTerraformDependencies` (`parity_test.go:345`) fails any attribute other than `for_each`/`depends_on` that isn't in `parityFields`, so adding `count` breaks it.
  - Indexed refs (`[0]`) fail the `TraverseAttr` check, which silently drops the dependency.
  - `data.digitalocean_sizes.hub` (`main.tf:1`) is unconditional, so it would still be read in existing mode.
  - `checkDeclarations` binds only variables to fixtures, so a Terraform droplet mock could drift from `droplet-responses.json`.
- **Failure mode:** The parity suite fails or is weakened, or the "no size lookup" check passes on Pulumi only.
- **Correction:**
  - Give `count` to the sizes data source too. Allow `count` in the dependency check and resolve index traversals.
  - Have `mock_data "digitalocean_droplet"`/`override_data` read `jsondecode(file("../testdata/droplet-responses.json"))`, and extend the checks to require that exact expression form.
  - Assert the Pulumi invoke token `digitalocean:index/getDroplet:getDroplet` appears exactly once and `getSizes` appears zero times.

**8. Improvement: preflight credentials are broader than needed.**
- **Location:** 02 preflight interface; 01 additive step.
- **Evidence:** "GET only" is enforced only by code, and `--state-dir "$STATE_DIR"` gives preflight access to the directory holding private keys.
- **Failure mode:** A preflight bug or misuse can write to the cloud or read key material, which goes against the minimal-privilege rationale.
- **Correction:**
  - Require a DigitalOcean custom-scoped token with read scopes only (droplet and firewall read), passed via environment, never argv.
  - Use a separate firewall-update token only for the approved additive POST.
  - Replace `--state-dir` with `--inputs "$STATE_DIR/iac/inputs.tfvars.json"` and `--evidence-dir "$EVIDENCE_DIR"`.

**9. Improvement: Docker's port publishing may block future Caddy on wg0 (requirement 3, future Caddy).**
- **Location:** 02 "Future Caddy" paragraph and preflight checks.
- **Evidence:** If the websites are Docker-published on all addresses for 80/443, Docker's NAT rule matches every local address, including the hub's overlay address. Traffic to `10.77.0.1:443` is redirected to the container and then dropped by latchlane's wg0→non-wg0 forward rule.
- **Failure mode:** This is safe today, but a future host Caddy bound to the overlay address never receives traffic. That undermines "Caddy on wg0 must be possible" and nobody would know until later.
- **Correction:** Preflight records whether 80/443 are served by host processes or Docker NAT, and the bind scope. The docs state that overlay Caddy then needs either a non-conflicting overlay port or a separate website-scope decision. Acceptance: a preflight evidence field plus a docs note.

**10. Improvement: peer listeners are exposed to every overlay peer (requirement 5).**
- **Location:** 03 Spark and Deck sections.
- **Evidence:** The hub forwards all overlay wg0→wg0 traffic, and peers have no input policy. Any Spark or Deck service listening on all addresses becomes reachable from every enrolled peer.
- **Failure mode:** Services on Spark that were only reachable from the LAN or Tailscale are now reachable over the overlay without anyone deciding that.
- **Correction:** Before activation, take a read-only inventory of each peer's wildcard and overlay listeners. Matt explicitly accepts the exposure. Record this in the live checklist without adding an ACL product.

**11. Improvement: new-host cloud-init may exceed DigitalOcean's 64 KiB `user_data` limit.**
- **Location:** 02 "Owner installer and shared cloud-init".
- **Evidence:** Cloud-init will now embed the Python wrapper and parser, the nft template, the units and sudoers.
- **Failure mode:** New droplet creation fails at apply, which the offline mocks don't catch.
- **Correction:** Add Go and Terraform tests asserting the rendered `user_data` stays under 64 KiB with headroom, at parity.

**12. Improvement (minor): skips and placeholders.**
- **Location:** 02 tests; 02 preflight interface.
- **Evidence:** `internal/e2e/netns_test.go:63` uses `t.Skip` when nft is unavailable, even with `LATCHLANE_WG_INTEGRATION=1`. The preflight example uses `$OWNER_HUB_SSH`, which the brief's placeholder set doesn't include.
- **Failure mode:** An explicit integration run can "pass" with zero assertions, and the docs drift from the agreed placeholders.
- **Correction:** Name `netns_test.go:38`/`:63` as must-fail under the explicit flag. Define `$HUB_SSH` as the routine admin and `$OWNER_HUB_SSH` as the owner, as a documented extension.

## Requirement map

| Req | Plan location | Acceptance criterion | Gap |
|---|---|---|---|
| 1 Existing mode in both engines, lookup only, backups/tags untouched, new-mode defaults, extra tags | 01 contract, state ownership, parity | Evaluated parity: one lookup, zero managed resources, five identical string outputs; new-mode `backups=false`; existing rejects extra tags | #7, #6 |
| 2 Firewall is operator-owned, additive step only when missing, no-op when present | 01 firewall section; 04 firewall gate | Zero writes when covered; ordered rules re-read before and after the additive POST | #5, #8 |
| 3 SSH installer, read-only preflight, dedicated table only, scoped forwarding, future Caddy | 02 preflight, nftables, installer; 04 VM gates | Foreign-table sentinels survive; wg0-only verdicts; rerun is idempotent | #2, #3, #9 |
| 4 `latchlane-admin`, constrained sudo, safe config, owner-only bootstrap, deploy proof before hardening | 02 privilege, installer; 04 host gate | `sudo -l` negatives; hostile configs rejected; SSH hardening last | #1, #4 |
| 5 Linux docs and skill, Spark always-on, Deck via nmcli, overlay ranges, verification | 03 all sections | Handshake, ping, MTU, latency, small calls; Deck outside home with autoconnect off | #10, #12 |
| 6 Approval gates, foundation merge later, no GitHub changes | 00 constraints and gates; 04 approval table | No live step runs without its named approval | None |

No privacy problems found: the plan uses placeholders, and the only literal addresses are the allowed overlay, LAN and CGNAT ranges.
