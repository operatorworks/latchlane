# Latchlane solo foundation

Status: Ready

Implementation has not occurred. The source baseline is the initial README and MIT license at `f28afb7c0f12c0bfc206b08edf735135fa373058`. This is a new Go application, skill, DigitalOcean hub and CI workflow.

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

Risk and readiness gates are split across the work packages. Before implementation completion, match pinned provider schemas, test invalid inputs and deployment parity, and exercise local state and QR. Before later deployment, the operator checks VPC and spoke route overlap, authorizes an actual provider plan and verifies console recovery. Before later private Crew acceptance, the operator supplies working HTTPS and the phone proves overlay routing.

## Open questions

- Blocking product decisions: none.
- Non-blocking operator checks: actual DigitalOcean VPC and spoke route overlap, simultaneous VPN behavior on the target phone, and availability of an existing trusted Crew HTTPS hostname that resolves to its overlay address.
- Recorded assumptions: Linux/macOS admin hosts, a dedicated Ubuntu 24.04 IPv4 Droplet, NYC regions and at least 2 GiB RAM for the starting provider policy, and strict rejection of the named collision ranges for overrides. Those constraints keep the solo support surface small and match the starting infrastructure precedent.

## Review record

See [selection record](research/decision.md) and [refinement dispositions](research/refinement/dispositions.md). Opus through Claude, Sol through Codex and Grok through Grok completed independent proposals and a fresh constructive refinement on the same plan snapshot. No native replacements. The [final reviewed packet](research/refinement/pass-1/prompt.md) has SHA-256 `eb0a4fa1566d72882ac7c82076cae003ae3d8308c7404b5993fb7d3f9d71d03e`. [Proposal manifest](research/proposals/pass-1/manifest.json), [refinement manifest](research/refinement/pass-1/manifest.json).

The execution files incorporate closure corrections after that snapshot, recorded in the dispositions. The corrections clarify protected setup and deployment order, IaC mock and fixture boundaries, revocation, and the distinction between implementation gates and later operator acceptance. They preserve the selected architecture and leave no material issue open.

## Work packages

1. [CLI state and WireGuard](01-cli-state-and-wireguard.md) establishes the Go module, trust boundary, IP policy and CLI.
2. [DigitalOcean parity](02-digitalocean-parity.md) implements the shared IaC contract, both deployments and their tests.
3. [Skill, docs and verification](03-skill-docs-and-verification.md) integrates setup, the Crew acceptance runbook and CI.
4. [Execution handoff](04-execution-handoff.md) sequences commits, verification and review in a separate session.
