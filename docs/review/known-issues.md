# Known issues: solo foundation (PR #1)

Review history: the correctness pass ran 19 rounds with Opus, Sol and agy in the Grok seat, and every accepted correctness finding was fixed through fix-29 (`70a1a63`). Review then stopped under a wall-time cap. One maintainability pass followed, and its three accepted important findings (M-05, M-07, M-09) were fixed in one fix session. No review round ran after that fix. The serial gates pass.

## Review coverage gap

| Item | Severity | Rationale |
| --- | --- | --- |
| Maintainability pass: Opus seat pending | coverage | Both Opus attempts returned valid JSON but said they left required tests, templates and documentation unread. Sol and agy completed with full coverage. The findings Opus did report were still triaged. |

## Remaining accepted maintainability findings (minor, not fixed under the cap)

| ID | Severity | Path | Finding and rationale |
| --- | --- | --- | --- |
| M-01 | minor | `infra/digitalocean/bootstrap.go` | Cloud-init rendering keeps two overlay substitutions for placeholders that the template doesn't contain. Dead code only; behavior is unaffected. |
| M-02 | minor | `infra/digitalocean/terraform/variables.tf` | Go and Terraform state the positive overlay base differently (Go requires a private address, Terraform requires `10.`). They agree today because the shared denylist removes the other private ranges, but editing that policy means knowing about the hidden Terraform restriction. |
| M-03 | minor | `internal/cli/cli.go` | Normal command parsing and parse-error JSON recovery duplicate the action and flag-consumption decisions. |
| M-06 | minor | `internal/state/store.go` | The anchored directory-entry identity rule is repeated in three places. |
| M-08 | minor | `internal/cli/native_linux_test.go` | Six CLI tests repeat the same binary build command, with inconsistent diagnostics. |
| M-10 | minor | `infra/digitalocean/parity_test.go` | Fixtures copy the default budget into 17 unrelated cases, so changing the default causes fixture churn. |
| M-11 | minor | `internal/wgconfig/endpoint_test.go` | Endpoint boundary tests index fixed positions in the unrelated admin CIDR denylist, so reordering that list breaks the test. |
| M-12 | minor | `internal/state/store.go` | Corrupt state content is represented as a `PathError`, and the CLI has to special-case that one value. |
| M-13 | minor | `internal/hubinputs/inputs.go` | Input decoding re-serializes an already validated map before decoding it again. |
| M-15 | minor | `internal/cli/native_linux_test.go` | Failures in the interrupted-restore regression discard the probe's assertion and scenario diagnostics. |
| M-20 | minor | `internal/qr/qr.go` | The close-key decision is repeated in three places. |

## Fixed from the maintainability pass

- M-05 (important): checked-open descriptor reuse in the state store.
- M-07 (important): stable identifiers and one extractor for README procedure tests.
- M-09 (important): shared artifact-name constants between writers and the QR destination guard.

## Pending operator acceptance

- Live DigitalOcean provisioning and a real phone enrolled through the official WireGuard app remain pending.
- Native macOS/Darwin behavior was checked by cross-compilation only.

## Known issues: existing-droplet hub and Linux peers

This branch went through a capped review gauntlet: ten correctness rounds and one maintainability pass, with Opus, Sol and agy in the Grok seat. Every accepted finding was fixed through fix-18 (`9e97102`), and the serial offline gates pass on that commit. The review stopped under a wall-time cap before a final re-review of fix-18, so fix-18 was checked by the gates and its own regression tests, not by another review round.

### Remaining accepted findings

None. The last accepted roots, F150–F162 from correctness round 10, were implemented in fix-18:
preflight freshness anchored at capture start, loader-mask handling, loaded WireGuard unit proof, SSH audit rollback, legacy firewall inventory reads, admin candidate-file error classification, Deck and Spark runbook recovery wording, owner sudo preflight, and transfer-receipt cleanup.

### Known limitations and pending acceptance

| Item | Severity | Status and rationale |
| --- | --- | --- |
| fix-18 not re-reviewed | minor | The cap ended review after fix-18. The eight serial offline gates pass, including 210 Python host tests with 3 operational opt-in skips. |
| Privileged disposable-VM host tests | pending | `TestHostPolicyCoexistence` and the host integration suite need a disposable privileged VM. They were not run on the Spark or any live host. |
| Shared-droplet coexistence | pending | Docker, the websites and Caddy coexistence must be confirmed by the read-only preflight on the real host before any install. |
| Existing cloud firewall rule | pending | Adding UDP 51820 is an operator step and is expected to be a no-op because the rule already exists. Any apply needs Matt's OK. |
| Spark `wireguard-tools` | pending | Installation waits on Matt's approval. |
| Steam Deck NetworkManager import | pending | Autoconnect default, profile persistence and polkit authority must be verified on the real Deck. |
| Outside-home Deck playtest | pending | Handshake, overlay ping, MTU, latency and small live calls from the Deck outside the home are not yet done. |
| Link created before PostUp ownership receipt | limitation | If wg-quick creates a link but times out before the ownership receipt, the link stays unclaimed under the scoped policy with `rollout_pending` and needs owner recovery. Unproven links are never deleted automatically. |
