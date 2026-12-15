| Explicit requirement | Plan location | Acceptance criterion / coverage gap |
|---|---|---|
| Terraform and Pulumi existing mode; lookup only; parity | 01, “State ownership and outputs” and “Behavioral tests and parity”; 04, B/F | One ID lookup, no size lookup, zero managed cloud resources, identical five string outputs; invalid lookup results fail. |
| Preserve existing attributes, weekly backups, tags and firewall associations | 01, “State ownership and outputs”; 04, before/after checks | Protected snapshots remain unchanged. New mode retains region/size behavior and `backups=false`; extra tags affect only new droplets and are rejected in existing mode. |
| Operator-owned firewall; expected UDP no-op; approved additive exception | 01, “Existing cloud firewall”; 04, approval gates | Enumerate direct and tag-selected firewalls. Present coverage produces zero writes. Approved missing coverage adds only the required rule to the applicable existing firewall, preserving other rules and order. No creation, attachment or import. Ownership tradeoff is documented. |
| Existing-host SSH installation; read-only preflight before mutation | 02, “Read-only preflight” and “Owner installer”; 04, D/G | Inspect rules, associated firewalls, UDP listeners, forwarding, Docker/backend/chains, backups, OS and both deployment identities before changes. **Sequencing and execution-boundary gaps: F1/F6.** |
| Preserve Docker, websites, ports, tables and unrelated forwarding | 02, “Dedicated nftables policy”; 04, disposable-VM and live gates | Repeated loads change only the dedicated table. Foreign policy, forwarding, Docker and website checks pass. No global flush or loader restart. Conflicting drops block deployment. Future overlay-bound Caddy remains possible without deployment or public allowances now. |
| Dedicated keyed admin; locked password; root/password SSH off; bounded privilege in both paths | 02, “Privilege boundary” and “Owner installer”; 04, gates | Effective sudo denies arbitrary commands; both site deployment identities work before hardening. **Bootstrap/recovery gaps: F1/F2.** |
| Strict config installation, sync, fixed lifecycle and safe reads | 02, “Privilege boundary and config lifecycle”; host tests | Renderer profiles pass; hooks, arbitrary commands/files, unsafe paths and disclosures fail. Durable/live revocation survives restart. **Contract gaps: F3–F5/F7.** |
| Linux docs/skill; admin-generated keys; protected render/scp delivery; no Linux QR | 03, opening scope and “Admin-generated keys and delivery” | Documented commands match implemented interfaces; transfer files are protected and removed after installation; canonical state remains protected. **Staging ownership gap: F5.** |
| Spark always-on service; approved tools installation; keepalive; no home forwarding | 03, “Spark”; 04, device gates | Matt separately approves package installation and subsequent changes. Service is enabled, active and persistent; keepalive is 25; existing forwarding and workloads remain intact. |
| Deck NetworkManager import, autoconnect off, immutable root preserved | 03, “Steam Deck” | Required import command works on the verified device version; admission follows autoconnect disabling; manual activation works. No pacman/root changes. Reboot/update persistence remains live acceptance. |
| Explicit deployment overlay; unchanged repository default; LAN/CGNAT coexistence | 00, outcome; 03, delivery and verification | Deployment uses `10.77.0.0/24`; default remains `10.231.77.0/24`. LAN `192.0.2.0/24`, CGNAT `100.64/10`, default routes and DNS remain usable. No subnet/default routing or alternate UDP port work. |
| Handshake, ping, MTU, latency, small Spark calls and outside-home Deck test | 03, verification; 04, definition of done | Fresh handshakes, measured reachability/MTU/latency, two bounded synthetic calls without secrets, and actual outside-home Deck evidence. Mocks cannot substitute. |
| Approvals, planning-only authority and future foundation integration | 00, constraints; 04, approval gates | Exact applies and host changes await Matt through the infra owner; Spark and Deck gates remain separate. No implementation, provisioning, GitHub changes, push, PR or merge is authorized now. |
| Privacy and review-process constraints | 00, constraints; 02, evidence; 03, delivery; 04, commands | Public output uses placeholders; sensitive evidence remains protected outside Git; no keys, profiles or credentials enter logs/context. No delegation, recursive panel, other-seat report reads or helper edits. Child invocations unset `CLAUDE_CODE_OAUTH_TOKEN`. |
| Confirmed compatibility context and retained state/key model | 00, application context; 01, contract; 04, work order | Recorded context remains consistent; existing state/key ownership and defaults are retained. Separate deployments prevent target-mode switching from destroying managed resources. |

1. **F1 — Blocking: preflight requires an account that installation has not created.**
   **Location:** `02-host-and-admin.md:31`, `:59`, `:61`.
   **Evidence/gap:** Read-only preflight requires a fresh `latchlane-admin` login, while the later installer creates that account. The same preflight section permits triggering deployment verification, which can mutate a website.
   **Failure mode:** First installation either cannot pass preflight or introduces changes inside the supposedly read-only phase.
   **Correction:** Separate owner-only read-only inspection, approved account/bootstrap changes, fresh admin login and deployment verification, then SSH hardening. Both non-root site workflows must pass before hardening. Test a host without the admin account and prove failed inspection causes zero mutation.

2. **F2 — Blocking: new mode lacks an explicit independent owner recovery mechanism.**
   **Location:** `02-host-and-admin.md:47`, `:63`, `:65`; `00-overview.md`, bootstrap privilege constraint.
   **Evidence/gap:** `cloud-init.yaml.tmpl:2–10` disables root/password SSH and defines only `latchlane-admin`. Removing that account’s full sudo removes the only explicitly configured general privilege route. An explicit cloud-init users list does not implicitly create the default owner account. [Cloud-init user semantics](https://docs.cloud-init.io/en/latest/reference/modules.html#users-and-groups).
   **Failure mode:** Routine administration works, but owner-only asset updates, key rotation or rollback require an unspecified privilege path. “Console recovery” is insufficiently precise: DigitalOcean’s SSH-based console and password-requiring Recovery Console have different dependencies. [DigitalOcean console requirements](https://docs.digitalocean.com/products/droplets/how-to/connect-with-console/).
   **Correction:** Specify and verify the independent owner mechanism for each host path. Preserve restricted routine administration and disabled root/password SSH. Disposable-host acceptance must demonstrate owner repair after hardening while arbitrary admin sudo remains denied.

3. **F3 — Blocking: the durable-commit error contract omits the post-replacement uncertainty state.**
   **Location:** `02-host-and-admin.md:53–55`, `:69`.
   **Evidence/gap:** The plan promises old configuration remains unchanged on errors before durable commit. Replacement occurs before directory fsync, which can fail independently. The repository already follows that ordering in `internal/state/store.go:266–279`. A disposable probe confirmed replacement remains visible when the subsequent directory fsync fails. [Directory durability requires a separate fsync](https://man7.org/linux/man-pages/man2/fsync.2.html).
   **Failure mode:** The wrapper reports an unchanged old configuration when the desired configuration is already visible but its crash durability is uncertain. Recovery can then misreport revocation or restore stale membership.
   **Correction:** Distinguish rejection before replacement, replacement with uncertain durability, durable commit, and pending live rollout. Preserve the desired candidate after replacement; never restore revoked membership. Stop the tunnel when revocation isolation is uncertain and require recovery before claiming completion. Inject file/directory fsync failures and interrupted executions at these boundaries.

4. **F4 — Improvement: duplicate-section rejection contradicts valid multi-peer renderer output.**
   **Location:** `02-host-and-admin.md:51`.
   **Evidence/gap:** The parser must reject “duplicate sections,” but `internal/wgconfig/render.go:28–30` emits one repeated `[Peer]` section per peer. Spark plus Deck requires multiple peer sections.
   **Failure mode:** A literal implementation rejects the actual two-device configuration despite accepting single-peer fixtures.
   **Correction:** Define exactly one `[Interface]`, zero or more `[Peer]` sections, unique keys within each section, and unique peer identities/addresses across sections. Acceptance must round-trip renderer output with zero, one and multiple peers.

5. **F5 — Improvement: transfer staging and privileged staging have conflicting ownership.**
   **Location:** `02-host-and-admin.md:17`, `:51`; `03-linux-peers.md:11`.
   **Evidence/gap:** Package 2 says root owns staging directories; package 3 requires the restricted admin to create a directory and scp the profile there.
   **Failure mode:** Routine enrollment fails on permissions or prompts an implementer to add privileged file-copy access.
   **Correction:** Distinguish admin-owned transfer staging from root-owned privileged scratch. Transfer files remain 0600 in an admin-owned 0700 directory; the wrapper receives only bounded stdin and never opens an admin-selected privileged pathname. Verify the complete scp-to-install flow using the restricted account.

6. **F6 — Improvement: specify where the installer and repeated preflight execute.**
   **Location:** `02-host-and-admin.md:9–10`, `:24`, `:59`; 04, package D.
   **Evidence/gap:** `preflight.py` is explicitly local and combines cloud GETs with SSH probes. The installer “reruns preflight,” but its execution location and invocation contract are unspecified.
   **Failure mode:** An implementer copies cloud credentials/evidence onto the hub, attempts to run local orchestration remotely, or relies on stale preflight results.
   **Correction:** Define the local approval/orchestration entry point and the remote privileged installer boundary. Keep cloud credentials and `$STATE_DIR` local; recheck mutable host conditions remotely immediately before mutation. Test that target mismatch or failed revalidation stops installation and that no cloud credentials reach the remote process.

7. **F7 — Improvement: status needs to distinguish desired configuration, live interface and service state.**
   **Location:** `02-host-and-admin.md:49–55`; `03-linux-peers.md:31`, `:43`.
   **Evidence/gap:** Safe status fields and handshake summaries do not define how operators establish durable/live membership agreement. Also, `wg-quick@wg0` uses `Type=oneshot` with `RemainAfterExit=yes`; service activity alone does not establish that the interface still exists. [Upstream unit](https://raw.githubusercontent.com/WireGuard/wireguard-tools/master/src/systemd/wg-quick%40.service).
   **Failure mode:** Recovery or acceptance reports success despite a missing interface, pending sync or mismatched membership.
   **Correction:** Define fixed, sanitized status output covering service state, interface presence, policy presence, durable/live public-membership fingerprints and rollout state. This needs no new distributed revision protocol. Test an active service with a missing interface, failed sync and successful revocation; emit no endpoints, private keys or profile bytes.
