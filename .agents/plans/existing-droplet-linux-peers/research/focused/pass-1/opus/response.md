I'm finishing the follow-up review: I've checked the revised plan against the source and am writing up the coverage table and remaining findings.

## Coverage of the requested corrections

| Item | Status | Where in the plan | Source check |
|---|---|---|---|
| Distinct owner access | **Mostly closed; one gap (F1)** | 01: new `owner_ssh_public_key`; existing mode rejects it. 02: `latchlane-owner` on new hosts, the host's current owner on existing hosts, owner repair tested after hardening | `cloud-init.yaml.tmpl:8` currently grants `NOPASSWD:ALL` to the admin. The droplet's `ssh_keys` puts the routine key in root's keys, but `PermitRootLogin no` (`:36`) blocks root login |
| Truly read-only preflight; account ordering | Closed | 02: GET-only cloud calls; a fixed SSH probe set; no `modprobe`; legacy tables inspected only if already present. Missing `latchlane-admin` is expected. The fresh admin login and any site test deploy are separate approved steps | — |
| Config replacement and durability | Closed | 02 defines four states: `rejected_before_replace`, `replaced_durability_uncertain`, `durable`, `rollout_pending`/`applied`. Fsync failure is handled on both sides of the rename. There is no rollback verb, and wg0 stops when revocation status is uncertain | — |
| Repeated `[Peer]` sections | Closed | 02: exactly one `[Interface]`, zero or more `[Peer]`. Duplicate fields within a section are rejected | `internal/wgconfig/render.go` `Hub` writes one `[Interface]` and one sorted `[Peer]` block per peer. The grammar test covers 0, 1 and many peers |
| Staging ownership | Closed | 02/03: a 0700 staging directory owned by the admin; the wrapper reads at most 64 KiB from stdin and never opens a file the caller names | — |
| Local vs remote boundary | Closed | 02: `preflight.py` runs locally. Only reviewed public assets and fingerprints go to the remote `install.sh`. Cloud tokens, state and evidence never leave the admin machine | — |
| Durable vs live status | Closed | 02: fixed status fields (unit enabled/active, actual wg0 presence, table presence, desired vs live membership fingerprints, rollout state). An active oneshot unit alone is not treated as healthy | — |
| Grounding claims I spot-checked | Hold | `LookupDroplet` / `LookupDropletArgs.Id *int` exist in the pinned SDK v4.81.0. Terraform parity runs through `terraform test -json -verbose` with mock providers, so the data-source lookup needs no credentials. The current resource list (sizes, tag, ssh_key, firewall, droplet, `for_each` alerts) matches 01's gating list | — |

## Each user outcome mapped to its acceptance criteria

| User outcome | Acceptance criterion in the plan |
|---|---|
| Look up an existing droplet; keep region/size for new droplets | 01 parity: one ID lookup, no size lookup, zero managed resources, identical five string outputs; tests with a non-default existing region/size; new-mode price guards and `backups=false` keep parity |
| Add UDP 51820 to the existing firewall as a no-op; no new firewall; tradeoff stated | 01: present rule means zero writes; if missing, an approved additive `POST …/rules`, then a re-read checking order. Tradeoff paragraph present. 04: before/after snapshot shows cloud rules unchanged |
| Backups and droplet attributes untouched | 01: existing mode manages no attributes. 02: preflight records backup schedule. 04: snapshot confirms all droplet fields, backups and tags are unchanged |
| Idempotent SSH install, no flush, only `inet latchlane`, Docker chains untouched | 02: one checked transaction; `TestHostPolicyCoexistence` (sentinel tables, unrelated forwarding); repeat-install VM test; real Docker backend in a disposable VM |
| Caddy can later be reached over wg0 without public exposure | 02: wg0 traffic to the hub is accepted with no public-interface accept; Docker DNAT conflict recorded in preflight; deferred in 00 |
| Preflight list (ruleset, firewalls and UDP coverage, listeners, ip_forward, Docker, backups, OS) | 02 required-checks list includes every item, plus site and deploy identities |
| Coexistence with Docker and both sites | 02/04: site health, deploy workflow and Docker networking compared before and after; foreign drop chain is a blocker |
| Root/password login off; $SITE_A deploy user verified | 02: SSH hardening is its own gate; `sshd -T`; second-session checks; site non-root proof required (see F1) |
| Extra tags at parity; no retagging in existing mode | 01: field validation, rejected in existing mode, applied only to new droplets; parity fixtures |
| Nothing applied without the owner's OK | 04 gate table; approval is never inferred |
| Restricted sudo on both paths, at parity | 02: fixed wrapper verbs, exact sudoers, byte-identical assets across engines; VM test that arbitrary commands are denied; checks of hostile wg-quick configs |
| Spark: wg-quick, keepalive, no port forwarding, tools only after approval | 03 Spark section; 04 gate; restart-persistence check |
| Deck: nmcli import, autoconnect off, no pacman | 03: import → modify → down → verify, with the hub admission held back until then; checked again after reboot |
| Keys on the admin machine, scp delivery, no QR | 03 delivery section |
| Handshake, ping, MTU, latency; small Spark calls; outside-home Deck | 03 steps 1–6; 04 operational definition of done |
| Overlay 10.77.0.0/24, default unchanged, LAN/CGNAT coexist | 03: explicit `--overlay-cidr`, route-overlap check; step 2 confirms LAN/CGNAT routes unchanged |
| Which approvals are still pending | 04 gate table; 00 constraints |

## Remaining material finding

**F1: The hub install is blocked by the SSH-hardening checks, and an owner who only logs in as root has no way forward.**

- 04's gate row for "Host install/hardening/config/service changes" lists "non-root site deploy proof" as a precondition. 02 also says "Do not proceed if root/password access is still required" without saying what is blocked.
- Hardening is the only step that depends on proving the $SITE_A deploy identity and the owner's non-root access. The user said turning root login off is *acceptable*, not that it must happen before the hub exists.
- **Failure scenario:**
  1. The infra owner currently reaches the shared droplet only as root (the DigitalOcean default), or $SITE_A still deploys as root.
  2. Read-only preflight passes on everything else.
  3. Under the current wording, the whole install stops, and the Deck→Spark outcome is blocked by an unrelated website check.
  4. Separately, 01 forbids changing the existing owner account, so a root-only owner can never satisfy "owner repair after hardening". Hardening has no path to completion inside this plan, and nothing says so.
- **Fix:**
  - Split the 04 row into two gates:
    - (a) Install, config and service: needs current preflight, recovery access and no foreign-chain conflict.
    - (b) SSH hardening: needs the fresh `latchlane-admin` login, a non-root owner login and both sites' non-root deploy proof.
  - Change 02's sentence to "Do not apply SSH hardening if root/password access is still required; record hardening as pending".
  - State that a root-only owner means hardening stays pending until the infra owner sets up non-root owner access themselves, outside latchlane-owned changes. Hub install and peer acceptance can still go ahead.

## Minor notes (not blocking)

- **Owner sudo wording:** 02 says "Remove the known NOPASSWD:ALL grant from the new cloud-init". But a locked-password `latchlane-owner` with "full owner privileges" will need a NOPASSWD grant of its own. State that this grant is exactly that one, for the owner account only, so implementers and reviewers don't treat it as a regression.
- **Plan status:** 00 still says "Status: Draft — refinement pending". Update it when the plan is finalised.

No other material findings: the remaining corrections close the gaps they targeted. I made no edits, so the checkout still shows only the untracked plan directory.
