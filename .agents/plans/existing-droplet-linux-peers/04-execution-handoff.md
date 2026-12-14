# 4. Execution handoff

This plan authorizes no implementation or apply. When implementation is authorized, use `$implementation-plan` numbered work files as the contract for `$plan-pr-loop`. Keep foundation integration explicit; no current GitHub changes.

## Work order

| Package | Change surface | Depends on | Completion evidence |
| --- | --- | --- | --- |
| A: public contract | 01: Inputs/Defaults/Validate/Decode, CLI flags and fixtures | foundation source | strict round-trip and cross-field cases |
| B: IaC parity | 01: Deploy, Terraform inputs/resources/data/outputs, mocks/parity tests | A | evaluated lookup/resource/output parity, zero managed resources existing |
| C: policy/admin assets | 02: new host assets, Bootstrap/cloud-init and Terraform asset rendering | A | strict parser/privilege tests, byte-identical assets, scoped table tests |
| D: preflight/install | 02: preflight.py/install.sh, protected evidence schema | B, C contracts | GET-only preflight, repeat install/partial-failure VM evidence |
| E: docs/skill | 03: runbooks and setup references | B–D commands fixed | placeholder-only command walkthrough and platform branches |
| F: offline integration | tests/CI plus all work files | B–E | full gates below; no credentialed provisioning |
| G: operational acceptance | 03 live checklist, cloud/host before-after checks | F and all approvals | real host/Spark/Deck evidence, pending until executed |

Request an earliest possible small read-only host compatibility probe from the infra owner, focusing on public UDP ingress and forwarding-chain drops; this can reject an unsuitable deployment before expensive live work. If access is unavailable, continue independent offline implementation and keep deployment blocked. B and C can proceed independently after A, but their shared cloud-init/parity edits need one integration owner. E can draft independently; finalize after commands stabilize. Do not run simultaneous applies or concurrent config/revocation rollouts. Use one engine per hub and separate external state per target; flipping new to existing in an existing stack risks destroy and must stop.

## Exact offline gates

Run from repository root with pinned Go 1.27.3, Terraform 1.17.3, provider lock and existing lint version. Helpers used for this planning workflow remain unchanged. New host tests join CI directly alongside Go and Terraform parity.

```sh
unset CLAUDE_CODE_OAUTH_TOKEN
test -z "$(gofmt -l cmd internal infra)"
go vet ./...
golangci-lint run ./...
go test -race ./...
bash infra/digitalocean/verify-offline.sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s infra/digitalocean/host/tests -p 'test_*.py'
bash -n infra/digitalocean/host/install.sh
git diff --check
```

The Python/host commands name proposed files. Do not rewrite skill helpers or weaken existing parity. Terraform is unavailable in the planning environment; implementation must provide evaluated Terraform evidence, not treat this limitation as parity success.

In an approved disposable privileged Linux VM:

```sh
LATCHLANE_WG_INTEGRATION=1 go test -count=1 -v ./internal/e2e -run '^(TestNamespaceHandshake|TestHostPolicyCoexistence)$'
LATCHLANE_HOST_INTEGRATION=1 PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s infra/digitalocean/host/tests -p 'test_host_integration.py'
```

The second test suite/name is proposed. Explicit integration requests must fail if privileges/tooling are unavailable; skipped tests cannot pass the acceptance gate. Do not run privileged installer tests on the developer workstation or live shared droplet. Include actual Docker backend coexistence, unrelated sentinel tables/forwarding, SSH service reload/second-session login, sudo negative cases, reboot policy ordering, idempotency and recovery injections. Include a first-install host without admin, owner repair after hardening, repeated Peer sections, active service with missing wg0, and file/directory fsync failures. Fixed read-only probes must leave loaded module and table inventories unchanged.

## Approval and integration gates

| Gate | Owner | Required before proceeding |
| --- | --- | --- |
| Foundation landing | repository owner | approved integration with unmerged PR #1 before final downstream landing |
| Existing host read-only evidence | infra owner | current all-firewall enumeration, backups schedule, OS/listeners/forwarding/Docker/site/deploy checks |
| Any IaC apply including lookup-only output recording | Matt via infra owner | exact source/input/plan hash, account/backend/target-state match, saved-plan/preview actions inspected for delete/replace and abort on any unexpected action, explicit OK |
| Firewall addition if absent | Matt via infra owner | identified existing applicable firewall, fresh missing-rule result, only approved additive rule; current expected no-op |
| Host install/config/service changes | Matt via infra owner | reviewed changes, current preflight, recovery access, no foreign-chain conflict |
| SSH hardening | Matt via infra owner | fresh admin login, non-root owner login, both non-root site deployment workflows verified; otherwise pending |
| Spark tools install and activation | Matt | package install approval and exact subsequent device-change approval |
| Deck access/import/manual activation | Matt | device access, local authority and import-admission sequencing |
| Live app/outside-home acceptance | Matt/operator | safe small-call route/input, bounded tests, real Deck external network |

No need to request these approvals during planning. If any live gate fails, record owner and evidence, leave deployment/acceptance pending and preserve existing services. Approval is never inferred from elapsed time.

Compare protected before/after snapshots: all droplet fields/backups schedule/tags/firewall associations unchanged; cloud rules unchanged in expected no-op; foreign nft/iptables structural policy unchanged; Docker/container networking, website HTTP(S) health and deployment key workflow work; ports unchanged except intended WG UDP listener; root/password login disabled only after gate; arbitrary admin sudo fails. Recheck after reboot/reload in approved window. Detect foreign policy drift separately from latchlane-owned changes.

## Definition of done and recovery

Code completion requires all offline and disposable-host gates with assertions proving requirements, docs/skill consistent with commands and a review of privilege failure modes. Operational completion additionally requires approved SSH hardening (root/password login disabled), shared-host acceptance, Spark service persistence, two small calls and actual outside-home Deck test with autoconnect off. Do not describe either stage as completed by this plan.

On partial IaC failure retain external state and reconcile with same engine; never destroy shared resources to recover. On installer failure preserve evidence and owned-file journal, stop wg0 if isolation is uncertain, and rerun or roll back only owned files. Config sync retries toward durable desired membership; never restore revoked peer access. Keep owner SSH/console and Tailscale as recovery routes. Do not change unrelated host settings during rollback.

Deferred: Caddy/website migration and overlay-only virtual-host exposure, ACLs, naming/DNS, alternate UDP port, direct mesh, state/key architecture changes, Tailscale seat removal, generic config-management platform. No external request blocks implementation. Actual host conflict, absent approvals, Spark tools and Deck access block their corresponding live steps.
