# Existing droplet and Linux peers

Status: Ready. Implementation has not occurred. No resources, device configuration, GitHub objects or deployments changed.

## Application context

```json
{
  "application_context": {
    "has_active_users": false,
    "backward_compatibility_required": false,
    "feature_flags": "not-applicable",
    "confirmation_digest": "ab97941855f64e2f51bbf671853250f752d4376b04ac72747311c6d6bc41ffcc",
    "confirmed_at": "2026-12-14T12:32:00Z"
  }
}
```

These standing defaults were supplied with the request on this date; the timestamp is the planning session's recorded confirmation time. This is an infrastructure capability, privilege-boundary change and operational documentation change. It affects public IaC inputs, CLI preparation, both engines, host assets, tests and the setup skill. There is no application migration or feature flag. Protect the shared host's unrelated workloads regardless of the absence of latchlane users.

## Outcome and design

The first Steam Deck reaches the always-on Spark through a DigitalOcean hub for game playtests. Use `10.77.0.0/24` explicitly for this deployment; retain repository default `10.231.77.0/24`. LAN `192.0.2.0/24` and CGNAT `100.64/10` routes coexist. Peers initiate outbound with keepalive 25; no home forwarding, subnet routing, default route or DNS changes.

The selected design has two separate phases: Terraform or Pulumi discovers the existing droplet and returns outputs; the infra owner separately preflights and installs host assets over SSH after Matt's approval. Existing mode owns no cloud resources. Both host paths share a strict routine-admin wrapper and dedicated-table policy. [Decision and comparison](research/decision.md) explains the base and rejected alternatives.

Before: new-droplet cloud-init grants full sudo, flushes the host ruleset and uses an unscoped forwarding drop policy. After: new mode retains provisioning and cloud-init; existing mode only looks up a droplet, followed by an owner-run idempotent SSH install. Both install the same scoped policy and constrained wrapper. New hosts explicitly separate an owner key/account from routine admin; existing hosts retain the established owner. Admin-generated peer files travel by scp to systemd on Spark and NetworkManager on Deck.

## Success criteria

- Existing-mode evaluated parity proves one ID lookup, zero managed resources and identical five string outputs. Droplet attributes, weekly backups, tags and firewall selection remain unchanged.
- Existing firewall UDP 51820 coverage causes zero writes. Missing coverage stops for an approved additive operator step on the same firewall, preserving every other rule and its relative order.
- Repeated installation preserves unrelated nftables tables, Docker behavior, listeners, website health and deployment access. Forwarding allows only overlay wg0-to-wg0 traffic and leaves unrelated traffic alone.
- Both paths deny arbitrary sudo and hostile wg-quick configs while permitting durable install, sync, fixed service lifecycle and safe status/table reads.
- Spark and Deck complete handshake, overlay ping, routing, MTU and latency checks; small Spark calls succeed; Deck repeats outside home with autoconnect off.

## Constraints and gates

Use only placeholders for private identifiers, addresses and paths. Runtime evidence stays in owner-only external storage. No private keys or profile contents in prompts, logs or commits. The shared host's web services and Docker remain externally owned. No new firewall, attachment, import, retagging or existing-droplet attribute management is permitted.

Foundation source is `53ddce181280292d07c524d39cd70d0618d2cf99`, branch `feat/solo-foundation`, unmerged PR #1. Implement against this foundation; landing/integration with that PR is a future gate, not a planning action. No backward-compatibility framework is needed, but existing cloud state must never be switched between target modes: use separate deployments/stacks, and stop on any unexpected destroy/replace.

Operational gates do not prevent writing implementation: Matt via infra owner approves each exact apply and host change; Matt separately approves Spark package installation; Deck access is required before device acceptance. Live gates remain pending. If preflight finds incompatible host/Docker drop chains, stop rather than modifying them; choosing another host or relaxing that boundary is an owner/user decision outside this plan. Site deployment identity proof is required before SSH hardening.

Non-goals: Caddy deployment, website migration, custom ports, DNS, ACL product, direct peer mesh, Tailscale removal, phone acceptance and packages 4–6 of the gap analysis. Later Caddy may bind the hub overlay address and receive wg0 TCP 443; this plan adds no public Caddy allowance or listener.

## Evidence and review

The [brief](research/brief.md) records verified source change points and evidence gaps. All three proposal sessions completed: Opus via Claude, Sol via Codex, and the requested agy seat in place of Grok. No native replacements. Sol's requested model is recorded; its CLI does not report independent model identity. agy identity is not inferred. All three completed constructive refinement, including fresh focused follow-ups for Opus/Sol and the successful agy retry after one timeout. Final reviewed packet SHA-256: `e61fca7980b1e9c73960211155204d590c9c4cc9ed525a99628a315e40cca6a6` ([snapshot](research/focused-packet.md)). Subsequent caller corrections clarify separate install/hardening gates, owner-only full sudo, bind the single provisioning key to owner, and specify conditional-default fixture changes; these edits are explicitly recorded in [dispositions](research/refinement/dispositions.md), not claimed as another reviewed snapshot. Raw transports are external; committed responses are privacy-redacted evidence.

## Document map

1. [01-cloud-contract.md](01-cloud-contract.md): shared inputs, cloud ownership, lookup and parity.
2. [02-host-and-admin.md](02-host-and-admin.md): preflight, SSH install, dedicated nftables and bounded sudo.
3. [03-linux-peers.md](03-linux-peers.md): file delivery, Spark, Deck and live checks.
4. [04-execution-handoff.md](04-execution-handoff.md): dependency order, verification, approvals and completion.

No cross-repository capability request is required. No unresolved product decision blocks coding; live coexistence and access are deployment gates. The panel is complete and all material findings have dispositions. No planning blocker remains. First implementation action is package A in 01-cloud-contract.md, followed by evaluated parity before any operational change.
