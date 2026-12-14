# Predeclared selection rubric
Hard gates: no shared-host resource ownership, no destructive firewall operations, strict least privilege, both engines at parity, privacy, approval gates.
Score 0–5 each: (1) state ownership and coexistence safety, (2) bounded privilege and config validation, (3) coherent minimal implementation with engine parity, (4) executable verification including negative cases, (5) Linux onboarding and explicit live gates. Simplicity breaks ties. Selection pending independent proposals.

## Selection
All three full independent proposals were read. Common cloud ownership is convergence forced by constraints, not three distinct architectures. Execution strategies differ materially: Sol uses a small explicit Python preflight/wrapper with owner SSH installer; Opus adds CLI cloud checks, cloud firewall data-source gating and generated scripts parsed from cloud-init; agy uses shell wrapper/preflight and shared file assets.

| Seat | Hard gates | Ownership | Privilege | Minimal parity | Verification | Linux gates |
| --- | --- | --- | --- | --- | --- | --- |
| Sol | passes with specified details | 5 | 5 | 5 | 4 | 4 |
| Opus | fails proposed Docker-chain write and unsafe routine rollback | 3 | 3 | 3 | 4 | 3 |
| agy | fails proposed Docker-chain write and Spark forwarding reset | 3 | 4 | 4 | 4 | 3 |

Choose Sol as base: fewest new CLI layers, zero existing cloud ownership and explicit owner/routine privilege split. No bounded divergence needed: generated-cloud-init extraction vs standalone typed Python assets, firewall lookup ownership and shell vs Python parsing are concrete differing execution/boundary axes. The shared lookup-only boundary itself is unavoidable convergence.

Adopt Opus/agy's explicit non-nil tags default, fixed sudo verb coverage, byte-equal assets, foreign-drop tests, non-root site deployment proof and public-output semantics. Reject Docker-chain edits, Spark ip_forward reset, unrestricted rollback, assuming Deck polkit/passwordless authority or profile persistence, using systemctl reload without verified support, and claiming systemd detects arbitrary global nft flushes. Prefer direct wg syncconf with durable desired config. Use firewall_id empty sentinel documented as no managed firewall.

No experiment provisioned infrastructure. Shared-state verification after all proposals: unchanged=true. Doctor verified installed/auth-ready CLI routes; Grok not launched because user assigned agy. No fallback/model substitution. Raw CLI transports retained externally; response redaction is explicit.

## Refined result
The selected ownership/architecture remains unchanged. Refinement added distinct new-host owner access, corrected initial-install inspection sequencing, clarified uncertain durability after rename, and made status represent desired/live membership rather than only service activity. The focused follow-up closed these boundaries. Final local corrections bind the one cloud provisioning key to owner (not routine admin), adapt conditionally-required owner-field default tests and split installation/hardening gates. See refinement/dispositions.md for every finding, evidence and rejection. agy recovered its single refinement timeout on a fresh retry; all three seats completed their roles. Ready does not authorize applying infrastructure or bypassing live gates.
