# Selection record

## Rubric fixed before proposals

Hard constraints are in the shared brief, especially same-cycle IaC parity, solo-only runtime, strict key boundaries, no live changes and independently testable delivery. Score each criterion 0–2 (missing, partial, executable).

1. Simple ownership and data flow across CLI, skill, and infrastructure.
2. Fail-closed key handling, recoverable local mutations and deployment.
3. Concrete provider parity with shared input and cloud-init contracts and offline evidence.
4. Correct split-tunnel behavior and evidence that Crew HTTPS traverses it.
5. Small ordered work packages and actionable verification without unavailable tooling.

## Proposal comparison and selection

All seats completed with one shared packet, SHA-256 `b2bb45a8272595c938a59607c028464bf4504c9c95b510268fda04d131b4e711`. The helper verified the subscription login routes. It requested Opus, Sol and Grok. Claude reported claude-opus-5-5 and Grok reported grok-4.7. Codex accepted the gpt-6.1-sol request without returning model identity. No usage-limit replacement was required. The worktree baseline and user confirmations remained unchanged. [Proposal transport record](proposals/pass-1/manifest.json).

| Approach and evidence | Ownership | Safety | IaC parity | Routing and Crew | Delivery | Total |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [Opus](proposals/pass-1/opus/response.md). Static user-data, separate key files, CLI output import and SSH sync. | 1 | 1 | 2 | 2 | 1 | 7 |
| [Sol](proposals/pass-1/sol/response.md). Admin CLI state, public bootstrap, explicit operator deploy, rendered mock-plan parity. | 2 | 2 | 2 | 2 | 1 | 9 |
| [Grok](proposals/pass-1/grok/response.md). CLI builds complete bootstrap and invokes the deployment tools after confirmation. | 1 | 0 | 1 | 2 | 1 | 5 |

Choose Sol's architecture. It honors user-selected IaC state ownership and future approval, keeps WireGuard keys out of provisioning, and proposes a useful behavioral parity seam. Omit its extra install script, output-import state, separate provisioning file lifecycle, finalize and doctor commands. Retain peer keys intentionally in a single encrypted-disk, owner-only local state file until revocation. This avoids orphan reconciliation and keeps QR reproducible. Explicit endpoint input and a checked operator runbook suffice for kit deployment. Compare Terraform's evaluated mock plan with Pulumi mocks directly, a transport verified in an isolated probe. The shipping definition allows capability-skipped namespace tests and defers real phone acceptance to an authorized operator.

Opus's static bootstrap would require key-only root SSH with its chosen provider key injection path. Its SSH sync expands the remote mutation and recovery boundary and proposes trust on first use. Do not use either. Adopt its Terraform default, alternate-screen QR and guard against cross-engine input drift. Grok's provider metadata and state receive the hub private key, and the CLI would gain apply, sync and recovery orchestration. Reject those custody and delivery costs. Adopt its lean interview output and shared input policy idea. Primary designs are materially distinct at the IaC bootstrap and post-provision handoff boundary, though all converge on local desired state, IPv4 split routing and the same cloud resource set. No divergence pass is needed.

Use high RFC1918 `10.231.77.0/24` for the checked conflict set, a narrow input policy and stable retired leases. Keep root SSH disabled through the common rendered template. Evaluate the account's actual VPC at future-preview time. Existing HTTPS over an overlay-reachable endpoint is a deployment prerequisite for a real Crew tunnel test. These choices require no upstream change and no product decision from the owner.
