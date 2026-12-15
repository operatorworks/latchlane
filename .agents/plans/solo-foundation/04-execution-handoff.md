# 04 Execution handoff

Use a separate fresh Codex CLI session in `/workspace/op-sessions/latchlane`. Check out or stay on `feat/solo-foundation`, confirm the planning commit and clean starting tree, and read all numbered files end to end before coding. If the overview status is Blocked, stop and report the named unblock action to Op. Keep one implementation session, with three ordered package commits and one review-gauntlet cycle. Use no Fable or Astra models.

| Order | Work and boundary | Completion gate |
| --- | --- | --- |
| 1 | [CLI, state and WireGuard](01-cli-state-and-wireguard.md). Implement module, state/security, allocation, rendering, CLI and QR. Define the public IaC handoff interface and complete its producer when the shared validation lands in package 2. | Run package 1's race tests, vet and build. Exercise init → add/list → render/QR PNG → remove in external temp state. Verify terminal QR using the test harness. |
| 2 | [DigitalOcean parity](02-digitalocean-parity.md). Implement public input builder, shared bootstrap, Terraform and Pulumi programs, validation, outputs and parity. | Run all package 2 commands. No credentialed provider calls. |
| 3 | [Skill, docs and verification](03-skill-docs-and-verification.md). Wire skill to actual CLI and both IaC paths, write quickstart and Crew notes, add CI and optional namespace integration. | Run all required package 3 and package 2 commands, dry rehearse both paths and record optional test availability. |

Commit as you go on the same branch. Complete each gate before moving to its consumers. Update docs and mocks together if the checked provider schema requires an adjustment. Keep terraform and Pulumi changes paired. Check that dry-run and test fixtures live outside the Git checkout or contain only safe synthetic public data. Never print or commit private keys. Never perform a live cloud apply.

## Definition of done

- The local rehearsal creates protected solo state, renders hub and client configs, adds and retires peers, and decodes the QR to the expected phone profile. The three future tiers are recorded and stop cleanly. Dry-rehearse the skill apply approval and handoff.
- The two DigitalOcean paths match resource graph, input rules/defaults, bootstrap payload, firewall, optional alerts and outputs. Their mocks and drift gate pass without cloud authorization or Pulumi CLI.
- Full Go and Terraform CI commands pass, all expected files are committed, and the checkout is clean. The optional sandbox handshake result is recorded as pass or an explicit capability skip. The quickstart defines both genuine overlay HTTPS and the existing-public HTTPS fallback.
- Run `$review-gauntlet` after implementation with seats `opus,sol,grok` and `CLAUDE_CODE_OAUTH_TOKEN` unset. Follow the skill’s correctness and maintainability passes and verify both checkpoint pushes target only `feat/solo-foundation`. Never push to main. Keep all secret-bearing files out of artifacts. No Fable or Astra.
- After the review cycle, give Op the final SHA and verification results. Op opens the PR for Matt to review and merge. The implementation/review agent never opens a PR or merges.

Later operator checks include an authorized apply, console and SSH recovery, official app QR enrollment, a working peer path and a phone opening the trusted Crew HTTPS URL over the WireGuard tunnel. Record these as pending in the implementation report.

Future work includes family/team/company provisioning, reverse proxy/private HTTPS provisioning, DNS, exit nodes, automated key rotation/backups and migrations of existing overlays. No changes to Crew, OpenPane or birbhomes.
