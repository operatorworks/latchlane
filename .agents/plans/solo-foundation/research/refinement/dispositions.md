# Constructive refinement dispositions

## Sol

| Finding | Disposition and evidence |
| --- | --- |
| Parent parity test cannot import the Pulumi Go main package. | Accepted. Package 02 specifies the importable production `Deploy` function, the thin main entry point, resolved outputs and registration capture in tests. The Pulumi Go SDK's mock monitor exposes resource registration RPC arguments, while ordinary mocks do not expose stack output payloads. Compare the actual return map exported by main. |
| Volatile revocation before persistent replacement can authorize the removed peer after a reboot. | Accepted. Package 03 writes and syncs the authoritative config first, retries runtime forward on failure, and checks both states before reporting success. Rollback cannot restore a revoked peer. |
| Locked user needs a defined sudo policy. | Accepted. The referenced birbhomes template uses a locked sudo admin with explicit NOPASSWD. Packages 02 and 03 require passwordless sudo and verify it before transferring configs. |
| Crew spoke activation is underspecified. | Accepted. Package 03 requires installing and activating the Crew peer, checking its overlay IP and handshake, and then testing HTTPS. |
| Draft review status, context digest and publication remain pending. | Accepted as a closure gate. The final overview records the review packet, seat results and readiness. The planning session independently recomputes the digest and verifies the scoped Git push. |

## Opus

| Finding | Disposition and evidence |
| --- | --- |
| F1 draft status, classified questions and digest. | Accepted. Overview now has a classified list. Closure requires all panels and digest verification. |
| F2 executable Pulumi boundary and Terraform availability. | Accepted. Package 02 uses the same deploy function in production and mocks, and fails the parity gate when Terraform is missing or wrong version. |
| F3 shared validation placement and fixtures. | Accepted. Package 01 locates the shared IPv4 policy, and package 02 reads a single fixture file with named Terraform runs. A credential-free Terraform probe confirmed test-run variables can load JSON with `file` and carry values to evaluated outputs. Keep test-run declarations static with coverage validation to avoid adding a generator. |
| F4 CLI defaults, tier messages, interface names and QR rehearsal. | Accepted. Packages 01 and 04 settle explicit scripted tier, exact recorded-only messages, constrained names, sanitized errors, and a PNG rehearsal. |
| F5 nftables chain ownership and test drift. | Accepted. Package 02 defines the chain policies. Package 03 extracts the production cloud-init ruleset for the optional namespace test. |
| F6 saved plans, external source copy and missing Crew instructions. | Accepted. Packages 02 and 03 document a Git archive, operator-only apply, exact quickstart section, two IaC paths and existing TLS/DNS prerequisites. DNS-01 is described as an existing operator capability when needed. No DNS or certificate changes belong to this work. |
| F7 automate skill contract checks. | Accepted for frontmatter, tier messages and representative published commands. Skip parsing arbitrary Markdown for CLI fragments. Keep human dry rehearsal for assistant behavior and approval review. |
| F8 ignore rules, Terraform scratch and gofmt. | Accepted. Packages 01–03 move ignore protection earlier, use external Terraform working data and check explicit Go directories. |
| F9/F12 overlay denials, region/size and state path handling. | Accepted as documented first-release choices in the overview. Keep the stricter denylist for the explicitly named conflicts and retain the referenced birbhomes NYC/2 GiB starting policy. Package 01 specifies Go's anchored file API and real-path checkout detection. |
| F10 gauntlet push destinations and review contract. | Accepted. Handoff cites the two passes actually prescribed by the provided skill and scopes checkpoint pushes to the feature branch. |
| F11 security documentation. | Accepted. Add a dedicated section to the solo quickstart. |

## Grok

| Finding | Disposition and evidence |
| --- | --- |
| 1. Init persists an immutable overlay and state location before the full interview. | Accepted. Package 03 collects and checks choices first. Packages 01 and 03 stop all network operations for future tiers and use the explicit recorded-only result. |
| 2. The skill needs the hub IP without opening private state. | Accepted. Packages 01 and 03 define public JSON, including overlap warnings and the field used to compare the IaC output. |
| 3. Pulumi handoff omits settings, directory, stack and output commands. | Accepted with operator-interactive apply. Both paths name their directory, backend/state and output commands. Pulumi's experimental saved-plan feature is unnecessary for the operator flow. The skill leaves cloud writes to the operator. |
| 4–5. Host firewall verdicts and sudo. | Accepted. Packages 02 and 03 specify accept input/drop forward base policies, the on-wg0 rules, key-only admin with passwordless sudo, and verification before secure transfer. |
| 6. Draft readiness and handoff. | Accepted at final closure. Status now reflects the completed panels and resolved implementation contracts. Non-blocking future operator checks remain listed. The handoff guard applies only if the plan is ever Blocked. |
| 7. Accept benchmarking and broader private ranges as VPC escape. | Rejected. The user explicitly permitted a choice of space. A different non-overlapping 10/8 /24 satisfies the identified default-overlap case. A VPC or operator network that consumes the full available set needs its own routing decision. Keeping the narrow configurable policy avoids reusing a benchmarking allocation or named collision ranges. |
| 8. Phone profiles need an existing resolver to resolve the private HTTPS name. | Accepted. Package 03 explicitly leaves the phone resolver untouched and requires existing overlay resolution and trusted TLS. |
| 9. Definition of done mixes local and live acceptance. | Accepted. Package 04 makes operator deployment, enrollment and genuine Crew-over-tunnel access later checks. |
| 10. Retired phone export remains on disk. | Accepted. Package 01 unlinks the canonical export after durable retirement, allows safe retry on cleanup error, and leaves arbitrary copies to documented manual cleanup. Two-file deletion is deliberately not represented as atomic. |
| 11. Parity opt-in and Go module layout. | Accepted. Ordinary Go tests skip Terraform process execution. Enabled CI parity fails on missing/wrong Terraform. Keep one Go module, the importable deployment package, and a full external deployment archive. |

## Closure

All three CLI reviews completed against the same reviewed packet. All implementation gates identified by reviewers have concrete corrections. The corrections keep the CLI as the desired-state owner, retain the operator-run deployment and the two existing parity paths, and introduce no external dependency. No architecture follow-up or unresolved blocking finding remains.
