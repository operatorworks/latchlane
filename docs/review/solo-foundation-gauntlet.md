# Solo foundation gauntlet

Branch `feat/solo-foundation` started at `1f46bc38629575e80a94f5b1d3637eb7db0aba2f`. The pinned `origin/main` merge base was `f28afb7c0f12c0bfc206b08edf735135fa373058`. The preflight dry-run push succeeded and GitHub reported ADMIN permission.

Both passes completed. Each checkpoint was verified against the staged tree and expected parent, pushed to `origin/feat/solo-foundation`, and confirmed through `git ls-remote`.

- Correctness checkpoint `34d6caf9b7adf82695af65ca71f9371036cc94fd`. Grok timed out on the first attempt for all three units. All three targeted retries completed on the original packet hashes with the same requested model. The lead used no native substitutions.
- Maintainability checkpoint `8d060945ee9e232f434e2f05df7b8534564b9f85`. All nine reports completed on the fresh packets from the correctness checkpoint.
- Every planned seat returned a valid report in both passes. No additional seat or model was used. This record is published in a documentation commit after the two checkpoints. Op owns PR creation and merge remains outside this session.

## Panel

The doctor verified all three subscription sign-ins with the Claude Code OAuth environment override unset. Opus planned three reviewers per pass. The requested panel also matched the change's risk across protected state, WireGuard and QR enrollment, two independent IaC implementations and operator deployment instructions. Unit A covered CLI and state. Unit B covered infrastructure and CI. Unit C covered documentation, the setup skill and historical planning context. Each unit used an identical packet for all its seats. The runner saved the full packet hashes in each manifest. Sol CLI banners identify their selected model. Only the native JSON envelopes identify returned provider model metadata.

| Stage | Unit | Seat | Requested | Returned model metadata | Result |
| --- | --- | --- | --- | --- | --- |
| planning | — | opus | `opus` | claude-opus-5-5 | complete, packet `3f1b86042a9b` |
| correctness | a | opus | `opus` | claude-opus-5-5 | complete, packet `6f223f9eb7e8` |
| correctness | a | sol | `gpt-6.2-sol` | gpt-6.2-sol (CLI banner) | complete, packet `6f223f9eb7e8` |
| correctness | a | grok | `grok-4.7` | unavailable | timed out at 600 s, packet `6f223f9eb7e8` |
| correctness | a-retry | grok | `grok-4.7` | grok-4.7 | complete, packet `6f223f9eb7e8` |
| correctness | b | opus | `opus` | claude-opus-5-5 | complete, packet `0489acc17729` |
| correctness | b | sol | `gpt-6.2-sol` | gpt-6.2-sol (CLI banner) | complete, packet `0489acc17729` |
| correctness | b | grok | `grok-4.7` | unavailable | timed out at 600 s, packet `0489acc17729` |
| correctness | b-retry | grok | `grok-4.7` | grok-4.7 | complete, packet `0489acc17729` |
| correctness | c | opus | `opus` | claude-opus-5-5 | complete, packet `46f36ca40cd1` |
| correctness | c | sol | `gpt-6.2-sol` | gpt-6.2-sol (CLI banner) | complete, packet `46f36ca40cd1` |
| correctness | c | grok | `grok-4.7` | unavailable | timed out at 600 s, packet `46f36ca40cd1` |
| correctness | c-retry | grok | `grok-4.7` | grok-4.7 | complete, packet `46f36ca40cd1` |
| maintainability | a | opus | `opus` | claude-opus-5-5 | complete, packet `312449bbb62d` |
| maintainability | a | sol | `gpt-6.2-sol` | gpt-6.2-sol (CLI banner) | complete, packet `312449bbb62d` |
| maintainability | a | grok | `grok-4.7` | grok-4.7 | complete, packet `312449bbb62d` |
| maintainability | b | opus | `opus` | claude-opus-5-5 | complete, packet `982b8a2af191` |
| maintainability | b | sol | `gpt-6.2-sol` | gpt-6.2-sol (CLI banner) | complete, packet `982b8a2af191` |
| maintainability | b | grok | `grok-4.7` | grok-4.7 | complete, packet `982b8a2af191` |
| maintainability | c | opus | `opus` | claude-opus-5-5 | complete, packet `b629cc752fc8` |
| maintainability | c | sol | `gpt-6.2-sol` | gpt-6.2-sol (CLI banner) | complete, packet `b629cc752fc8` |
| maintainability | c | grok | `grok-4.7` | grok-4.7 | complete, packet `b629cc752fc8` |

Artifacts are in `/workspace/op-sessions/latchlane-gauntlet.CkMPny`. The planning packet and reports are under `planning-packet.md` and `planning/`. The pass directories contain the manifests and per-seat reports.

## Correctness findings

| Finding and seats | Disposition and evidence |
| --- | --- |
| A and C, Opus and Sol · JSON error format lost on invalid options | Fixed. The external binary probe returned exit 2 and plain stderr before. It now returns exit 2, valid JSON on stderr and empty stdout. The lifecycle test checks both streams. |
| C, Opus · Invalid first initialization creates state | Fixed. The external binary probe showed a directory after rejecting a reserved overlay. Validation now runs before opening a new store, and the probe confirms no directory remains. |
| C, Opus · Generic diagnostics hide invalid state paths and malformed state | Fixed. The CLI reports classified path errors as invalid input and retains an operational recovery message for corrupt state. Strict state decoding rejects duplicate or unknown members. |
| A, Sol · Empty explicit state directory could mutate default state | Fixed. An external binary with isolated XDG state returned 0 before and 2 after. Only an omitted flag selects the default. |
| A, Sol · Path can change between ancestor checks and state creation | Fixed. The old code checked a pathname and later reopened it. The new code traverses anchored directories, confirms identity, checks checkout markers at each level, and rejects unsafe shared parents. The external binary probe confirms rejection of a non-sticky shared writable ancestor. |
| A, Opus · macOS temporary paths and symlinked default-state ancestors | Fixed for tests and documented for operators. State-path symlink rejection is an explicit plan boundary. Tests resolve their temporary roots and the quickstart requires the physical path. |
| A, Sol · State published with owner-write permission masked by umask | Fixed. Under umask 0277, the previous mutation published mode 0400 and the next read exited 1. The revised binary publishes 0600 and reads it successfully. |
| A, Sol · Newly created directories and retired-name retries can bypass durability checks | Fixed. Static evidence showed only destination directory sync after publication and an early success when a previous cleanup already unlinked the file. Creation now syncs containing directories, and retirement retry syncs the state and existing export directory. No power-loss test ran. |
| A, Opus · Canonical hub snapshot retains revoked peers | Rejected as a state-model bug. The repro confirms an already-rendered snapshot stays at its recorded revision. The plan explicitly requires rendering again after peer mutations. The runbook now calls for one rollout at a time and discarding older candidates, closing the operational gap raised by Sol C. |
| A, Opus · An overlay endpoint is accepted for a spoke | Fixed for endpoints inside the overlay. The CLI now rejects the overlay hub IP in render or QR and tells the operator to use the deployed endpoint. Other unicast test addresses remain valid as required for local verification. |
| A, Opus · Hex-suffixed atomic write temporary files can remain after a hard kill | Deferred. The files remain owner-only beneath protected state. Automatic cleanup across arbitrary QR destination directories has no supported ownership index. An interrupted write can leave a protected copy requiring operator cleanup. |
| A, Opus · Test only checks the literal PrivateKey field | Fixed. Lifecycle assertions inspect captured output against the ephemeral generated keys in memory as well as JSON shape. |
| A, Opus · Missing behavior coverage | Partially fixed. Tests now check routing fields, concurrent duplicate registration and invalid initial state options. Dedicated allocation exhaustion, fault-injected sync/retry and terminal resize tests remain follow-up coverage. Existing tests exercise PNG decoding and alternate-screen cleanup. |
| A, Sol · Terminal can claim alternate-screen support and ignore the escape sequence | Rejected as an implementation defect in the supported terminal contract. Terminal mode requires advertised alternate-screen capabilities and an interactive controlling TTY. A terminal that disregards its own capabilities is outside that boundary. |
| A, Sol · Namespace ping round trip can miss an incorrectly forwarded request | Fixed in the test. The secondary namespace now measures receipt separately and proves the counter works with a control ping. Runtime verification skipped because the environment lacks WireGuard and nftables tools. |
| B, Opus and Sol · Fresh Ubuntu SSH socket activation can abort forwarding setup | Fixed in the shared template. The inactive-service stub probe changed from exit 1 before forwarding setup to exit 0 with setup reached. Bootstrap creates the runtime directory before SSH validation and uses an active-service-only reload. No live image was booted. |
| A and B, Sol · Explicit null budget silently defaults in Terraform | Fixed. Terraform retains its defaults for omitted inputs and rejects explicit null. Both engine harnesses exercise the null-budget case. |
| B, Sol · Mixed-case JSON budget name can change cap behavior | Strict case-sensitive decoding now rejects mixed-case and duplicate names in Pulumi. Terraform warns and applies its declared variable defaults for unknown top-level tfvars keys. Full parser parity for hand-edited files remains deferred. The supported deployment path snapshots the canonical generated file. |
| B, Opus and Sol · Mock size lookup misses guards or lost filters | Fixed. Both success harnesses assert slug and region filters. Both engines exercise unavailable, wrong slug/region, expensive, undersized, missing and multiple size cases. Pulumi also simulates lookup failure. Terraform's mocked provider cannot emit an arbitrary provider read error, and its data-source dependency propagates actual lookup diagnostics. |
| B, Sol · CI checks only the clean worktree for whitespace | Fixed. Static evidence showed an unstaged diff check after checkout. CI now checks committed changes from the push or pull-request base. Actionlint and the branch diff check passed. |
| C, Opus · Lost-phone procedure gives no usable new name | Fixed. The quickstart says names are single-use and gives `phone2` as an example. The CLI lifecycle confirms the retired name remains unavailable. |
| C, Sol · Parallel rollout instructions can restore an old peer revision | Fixed in the manual procedure. It requires one operation at a time, a fresh render and discarding superseded staging files. |
| C, Sol · wg-quick strip does not validate WireGuard key/config syntax | Fixed in the procedure. It now requires validating the stripped result with WireGuard on a temporary interface in an isolated namespace before durable installation. The live command sequence was unavailable on this host. |
| C, Sol · Failed initialization can fall through to input generation | Fixed. The published shell block now requires successful initialization before preparing inputs. |
| C, Sol · Pulumi can re-read mutable inputs after review | Fixed in the operator procedure. It uses a deployment-specific snapshot and checks its hash at review and again before approval and apply. Both IaC procedures use that same snapshot rule. |
| C, Sol · Quickstart assumes an executable is on PATH | Fixed. The quickstart now calls out PATH setup before its examples. |
| A, Grok · Retryable generic diagnostics for corrupt state and existing QR | Fixed. Corrupt state now keeps its recovery message and the exclusive QR destination reports that it already exists. The lifecycle test still verifies refusal to overwrite. |
| A and C, Grok · Missing commands exit successfully | Fixed. Empty root or group invocations now exit 2. Explicit help still exits 0. |
| A, Grok · QR dismissal leaves echoed or unread characters | Fixed. Terminal mode disables echo and consumes characters through Enter. The PTY probe verified the input was hidden and that alternate-screen and input modes were restored. |
| B, Grok · Packaged nftables configuration may supersede early cloud-init write | Fixed in the shared template. Cloud-init defers the write until after package installation. Bootstrap checks the loaded forward chain policy before enabling forwarding. The local probe and evaluated parity passed. |
| B, Grok · Terraform accepts trailing newline in SSH key | Rejected. A provider-free Terraform console test returned false for the claimed end-of-line match. RE2's dollar anchor requires end-of-text in the mode used here. |
| C, Grok · Pulumi registers resources before validating direct inputs | Rejected. The complete Unit B files show the Pulumi entry point decoding and validating inputs. Deploy also calls Bootstrap, which validates the entire input, before any lookup or registration. |
| C, Grok · Relative wg0.conf can select the wrong file during staging | Fixed. The runbook passes the absolute staging path to wg-quick before validating the stripped file in an isolated namespace. |

## Coverage gaps

- Unit B, Opus. The input-write behavior is covered by Unit A and by inspection of the local rename operation. The external rehearsal also exercises both IaC paths.
- Unit C, Opus. The missing-export retry is covered by inspection of `Store.Remove` and the no-peer-render retirement probe. State roots use physical paths under the state ownership contract. The strict rejection is covered by Unit A.
- Unit C, Sol. Unit B includes both deployment entry points, the shared decoder, Terraform variable declarations, the CI workflow and the evaluated parity test. The lead inspected those files when judging the cross-unit findings.
- Unit A, Grok. Unit B includes both the cloud-init and the renderer. The lead traced the namespace test directly to the shared filter. Runtime namespace verification is still skipped for missing tools.
- Unit C, Grok. Full bootstrap, Pulumi entry-point, state, network policy and rendering files were reviewed in Units A and B. The lead verified the claimed registration order against those files. The namespace test remains a capability gap.

## Maintainability findings

| Finding and seats | Disposition and evidence |
| --- | --- |
| A, Opus, Sol and Grok · Peer lifecycle decisions spread across CLI, allocation and validation | Fixed. Direct model calls previously accepted duplicate names, and CLI had its own capacity and retirement logic. The model now owns duplicate checks, allocation, retirement and revision derivation. The CLI maps the model outcomes to the existing messages and status codes. Model tests cover duplicate, idempotent retirement, retired lease preservation and exhaustion. |
| A, Opus and Sol · JSON mode decided by divergent flag logic | Fixed. Successful invocations use the parsed flag. Recovery after a parse error inspects the remaining arguments using registered option shapes, supports either hyphen spelling and Boolean assignments, and preserves the earlier verified error-format requirement. Lifecycle tests cover unknown options followed by either spelling. |
| A, Opus · First-run options and overlay parsed repeatedly | Fixed. The ordinary first run parses into a typed configuration before creating state, and the locked creation path reuses it. If a state file changes between the existence check and lock, the existing-state check still wins or creation validates once under the lock. |
| A, Sol · A misspelled or absent reserved-range group disables checks | Fixed. Static evidence identified string-indexed lookups. Go now requires both named fixture groups and selects each through an explicit function. Terraform consumes the same file. |
| A, Sol · Future-tier test uses the implementation to generate its expected text | Fixed. Tests compare parsed JSON with the three literal contract messages and the recorded-only status. |
| A, Grok · Remove the single-caller root sync used by retirement retries | Rejected. The canonical state rename and peer export unlink are distinct writes in different directories. A retry must still confirm the prior retirement was synced, including when no export exists. The name now distinguishes the state sync from export cleanup. |
| A and C, Grok · Init and input preparation duplicate warning routing | Fixed. Both public results go through the same warning formatter for text mode. JSON continues to include warnings in the result. |
| B, Opus, Sol and Grok · Terraform tests repeatedly bind the same eight fixture fields | Fixed. Terraform reads the shared required inputs once and binds only case overrides. The parity check verifies every override reads its matching fixture field rather than merely matching run labels. |
| B, Opus, Sol and Grok · Terraform-only configured fields can bypass the parity projection | Fixed. Static inspection confirmed the projection silently dropped unlisted keys. Explicit Terraform resource attributes and blocks now fail the parity test if they lack a comparison mapping. |
| B, Opus · Go and Terraform independently define size lookup responses | Fixed. Both read the same provider-response JSON. Only the Pulumi SDK property name translation remains in the mock adapter. |
| B, Opus · Name, region, size-slug and email rules lack aligned negative fixtures | Fixed. Each boundary now has a shared rejecting fixture exercised by both engines. |
| B, Sol · Terraform could remove an optional default without exercising the actual default path | Fixed. The new `parity_defaults` case supplies only required values to both engines and compares their evaluated results. |
| B, Opus and Sol · Pulumi derives overlay hub address twice with a late error branch | Fixed. Shared bootstrap returns the validated address used in its payload, and Pulumi exports the same value. Terraform already uses one local address for both surfaces. |
| C, Opus · Committed review status is stale | Fixed by this report, which records both pass results and checkpoint SHAs. |
| C, Opus · Offline verification commands are duplicated in CI and the README | Fixed. CI and the README now call the same repository script. The script manages temporary Terraform data and clears inherited provider and Terraform variable overrides. |
| C, Opus and Sol · Two deployment command tables drifted | Fixed. The quickstart links to the DigitalOcean deployment procedure and identifies the two enrollment outputs. |
| C, Sol · The first wg-quick strip command sends a secret-bearing profile to stdout | Fixed. The published command writes to a protected scratch file under umask 077. The subsequent validation reads that file. |
| C, Sol · Input preparation can follow unresolved initial overlap warnings | Fixed. The independent command blocks now require successful initialization and operator review of its warnings before input preparation. |
| B, Grok · IPv4 bounds and overlap logic duplicated in HCL | Fixed. Terraform compares each pair at the shorter prefix length, sharing reserved prefix metadata and removing repeated octet arithmetic. Separate validations keep their variable-specific errors and avoid a Terraform dependency cycle. Shared fixtures cover the upper boundary of each reserved range example. |
| B, Grok · Negative size tests can fail for a stale mock slug instead of their intended condition | Fixed. The mock response derives slug and region from the requesting fixture and shares the changed response fields across both engines. The wrong-slug case explicitly returns a different slug. |
| C, Grok · Unsafe artifact directory gets a generic retry message | Fixed. The store now returns sanitized path diagnostics for unsafe or changed artifact directories. The CLI already renders that error class directly. |
| C, Grok · Terminal QR holds the exclusive state lock throughout enrollment | Fixed. The snapshot is generated under the lock, then the CLI releases it before showing the QR. The PTY rehearsal verified that peer list completed while the QR remained displayed. |
| C, Grok · Pulumi dependency edges are untested | Rejected. The normal Go mock suite already asserts firewall, SSH-key and tag dependencies from the Pulumi registration metadata. The Terraform check remains separate and CI runs both. |
| Lead · PNG verification failed intermittently in the detector | Fixed in the verification harness. Three of 150 repeated lifecycle runs failed through the general photo detector, and integer-pixel rendering did not eliminate the failure. The clean-image decode path recovered the exact unchanged profile for 300 consecutive runs. The external binary rehearsal now uses that path too. |

## Final local verification

| Verification | Result |
| --- | --- |
| `gofmt -l cmd internal infra` | Passed, no unformatted files |
| `go vet ./...` | Passed |
| `go test -race ./...` and an uncached run with `-count=1` | Passed |
| `golangci-lint run ./...` | Passed, zero issues |
| `actionlint .github/workflows/ci.yml` | Passed |
| `git diff --check` and comparison against the pinned base | Passed |
| `terraform fmt -check -recursive infra/digitalocean/terraform` | Passed |
| Terraform in `infra/digitalocean/terraform`, `init -backend=false -input=false -lockfile=readonly`, `validate`, and `test -no-color` | Passed with isolated data directory and mock provider, 22 passed and zero failed |
| `LATCHLANE_TERRAFORM_PARITY=1 go test -count=1 ./infra/digitalocean/...` | Passed, evaluated resources, outputs and bootstrap for both alert modes and the required-inputs-only case |
| `go build ./...` and `go build -o "$temp/latchlane" ./cmd/latchlane` | Passed |
| External-state binary rehearsal | Passed for both IaC selections, add/list, hub and peer renders, PNG decoding against the peer profile, retirement and all three recorded-only tiers |
| `LATCHLANE_WG_INTEGRATION=1 go test -count=1 -run TestNamespaceHandshake -v ./internal/e2e` | Skipped by the harness at gauntlet time because `wg`, `wg-quick`, `nft` and `ping` were absent. Run later after the tools were installed; see WireGuard namespace handshake follow-up below. |
| Local PTY QR rehearsal | Passed for hidden typed input, Enter dismissal, alternate-screen cleanup and restoration of terminal mode. Peer list completed during the display |
| `bash infra/digitalocean/verify-offline.sh` | Passed through the same entry point CI now calls |
| Scratch parity regression probes | Passed. The gate rejected a removed Terraform default, an unmapped Droplet setting and a misbound null-budget fixture. |

The external artifact directory contains the full verification logs and reproduction scripts. The cloud bootstrap probe used local stubs. Terraform used its mock provider and Pulumi Go used the mock monitor. Source and documentation link checks passed. The Darwin arm64 cross-build passed during correctness verification.

## Pending operator acceptance

Live DigitalOcean provisioning, console and SSH recovery, VPC and spoke route checks, official-app enrollment, reachability and trusted Crew HTTPS over the phone tunnel remain operator work. No deployment or credentialed provider call ran. Review follow-ups are recorded in the dispositions above.

The correctness bootstrap review used the [Ubuntu 24.04 OpenSSH socket-activation record](https://lists.ubuntu.com/archives/foundations-bugs/2024-June/517043.html), [systemd's service command reference](https://www.freedesktop.org/software/systemd/man/255/systemctl.html), and [cloud-init's deferred write-files documentation](https://docs.cloud-init.io/en/24.3/reference/modules.html).

No reviewer decision is required before Op opens the PR. The remaining review follow-ups are the protected residue from interrupted writes, stricter handling of hand-edited tfvars, and additional fault-injection and terminal-resize coverage.

## WireGuard namespace handshake follow-up

After the gauntlet, the missing tools were installed on the verification host and the namespace handshake test ran at head `3183ae2d6bc775b7ab5d1a6df959e50d2a2ea4f9` on `feat/solo-foundation`. The test exercises hub and peer profiles rendered by the latchlane WireGuard renderer, plus the nftables policy from the shared DigitalOcean bootstrap template, inside three network namespaces (hub and two spokes) linked by veth pairs.

Command, run as root because creating network namespaces, WireGuard links and nftables rules requires elevated privileges:

```
sudo env PATH="$PATH:/usr/sbin" LATCHLANE_WG_INTEGRATION=1 go test -count=1 -run TestNamespaceHandshake -v ./internal/e2e
```

Result: passed (`--- PASS: TestNamespaceHandshake`, about 5.2 s). It was repeated three more times without the race detector and once with `-race`, and passed every time.

What the passing run proves:

- Both spokes complete a WireGuard handshake with the hub. The hub's `wg show wg0 latest-handshakes` reports a nonzero timestamp for each spoke.
- One spoke reaches the other spoke's overlay address by pinging through the hub, so the hub forwards overlay traffic between peers.
- A request from a spoke to a destination outside the overlay is dropped. The destination's nftables counter sees the hub's control ping but does not increase for the spoke's request.
- After the hub removes a spoke's peer, that spoke can no longer reach the other spoke.

Tool versions: wireguard-tools v1.0.20210914, nftables v1.1.3, iproute2 6.15.0, iputils-ping 20240905, kernel 6.12.115 with built-in WireGuard, Go 1.27.3.

Cleanup: after the runs, `ip netns list` showed no remaining namespaces and no WireGuard or veth interfaces were left behind.

Re-verification after this run, with no source changes: `gofmt -l cmd internal infra` reported no files, `go vet ./...` passed, `go test -race -count=1 ./...` passed and `golangci-lint run ./...` reported zero issues. The handshake test itself is not run unprivileged, since it skips when namespace creation is unavailable.

Still pending operator acceptance: live DigitalOcean provisioning, a real phone enrolled through the official WireGuard app, and the remaining post-merge checks listed above.
