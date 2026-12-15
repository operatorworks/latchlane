Use **lookup-only cloud infrastructure plus an explicitly operated host installer**, with the same constrained administration assets shared by new and existing hosts.

I inspected the requested checkout and pinned Pulumi SDK. Targeted Go tests passed. Terraform is unavailable here, so Terraform execution and evaluated parity remain **unverified**. No repository files were changed; planning reports were left unread. No live cloud or device probes were performed.

1. **Package 1: existing-droplet inputs, lookup and parity**

   **Ownership:** the infra owner owns cloud credentials, external state and execution. Matt approves the exact deployment through that owner. Existing droplets, backups, tags and firewalls remain outside Latchlane’s managed ownership.

   Extend `internal/hubinputs/inputs.go` with:

   | Proposed field | Contract |
   |---|---|
   | `Target TargetMode` | `"new"` by default; alternatively `"existing"` |
   | `ExistingDropletID string` | Canonical positive decimal ID; required only for existing mode |
   | `ExtraTags []string` | Bounded, distinct tag names; empty by default; rejected when nonempty in existing mode |

   Keep strict JSON decoding. Retain the state/key model and repository overlay default, `10.231.77.0/24`.

   Add corresponding flags to `internal/cli/infra.go`: `--target`, `--existing-droplet-id`, repeated `--extra-tag`. The overlay continues to come from initialized state. For this deployment, initialization must explicitly select `10.77.0.0/24`.

   Implement the branches as follows:

   - **Terraform:** conditional `data.digitalocean_droplet.existing`, selected solely by ID. Give every creation resource and the size lookup a creation-only condition. Update indexed references, outputs and dependency checks.
   - **Pulumi Go:** validate first, then branch before `Bootstrap`, `GetSizes` or resource registration. Existing mode calls the pinned SDK’s `LookupDroplet` with `LookupDropletArgs.Id`.
   - Existing mode registers **zero DigitalOcean managed resources**: no droplet, tag, SSH key, firewall, attachment or alert. Reject nonempty `alert_email` rather than silently promising alerts.
   - Region, size and creation budget never become desired properties or eligibility constraints for an existing droplet. Document their creation-only meaning.
   - New mode preserves the current region/size behavior and `backups=false`. Apply extra tags only to the new droplet; retain the dedicated Latchlane tag as its managed firewall selector.

   ID lookup is supported by the pinned Terraform provider’s [data-source documentation](https://raw.githubusercontent.com/digitalocean/terraform-provider-digitalocean/v2.109.0/docs/data-sources/droplet.md).

   Retain the five string outputs. In existing mode, derive address, endpoint and ID from the lookup; derive the overlay hub address from state; return `firewall_id=""`, explicitly meaning **no managed firewall**. Associated external firewalls belong in the protected preflight report.

   **Files:** modify `inputs.go`, `infra.go`, their tests, `deploy.go`, Terraform `main.tf`, `variables.tf`, `outputs.tf`, `deploy_test.go`, `parity_test.go`, shared fixtures and `terraform/tests/hub.tftest.hcl`. Add **new** `internal/hubinputs/inputs_test.go` and **new** `testdata/droplet-responses.json`.

   Extend parity beyond managed properties:

   - Capture Pulumi invokes and Terraform evaluated data-source values.
   - Compare lookup ID, normalized results and all five outputs.
   - Assert exactly the intended droplet lookup, no size lookup and zero managed resources in existing mode.
   - Include fixtures with backups enabled, nondefault region/size and unrelated tags.
   - Exercise missing/malformed ID, missing IPv4, lookup failure, existing-mode extra tags and alerts.
   - Preserve new-mode price, size, dependency and extra-tag parity checks.

   Terraform mocks can resolve reads during planning, so the test must inspect evaluated data and configuration rather than assuming every read appears in `resource_changes`.

2. **Package 2: read-only preflight, owner bootstrap and constrained administration**

   **Ownership:** only the infra owner performs bootstrap after Matt’s approval. Routine `latchlane-admin` access cannot install software, change SSH policy, alter firewall policy or become unrestricted root.

   Proposed **new** files under `infra/digitalocean/host/`:

   | File | Responsibility |
   |---|---|
   | `preflight.py` | Read-only cloud/SSH collection; protected report and redacted summary |
   | `install.sh` | Explicit owner-run, idempotent existing-host installation |
   | `latchlane-admin.py` | Root-owned constrained administration wrapper |
   | `latchlane.nft.tmpl` | Dedicated-table policy |
   | `latchlane-nft.service` | Dedicated policy persistence |
   | `tests/` | Parser, privilege-boundary, idempotency and recovery tests |

   Use Python standard-library types such as `PreflightReport`, `HostPolicy`, `HubConfig` and `PeerConfig`. The wrapper’s executable interface is a fixed operation enum: `install`, `sync`, fixed service lifecycle operations, `status` and `nft`. Config installation accepts bounded **stdin**, never a caller-selected privileged filename.

   Modify `bootstrap.go` and `cloud-init.yaml.tmpl` to render the same wrapper, policy and service assets for new hosts. Terraform and Go must render identical cloud-init. Existing hosts never receive cloud-init.

   **Preflight precedes every mutation.** Collect privately:

   - OS, architecture, package/tool versions, existing `wg0`, UDP listeners and `ip_forward`.
   - nftables hooks, priorities, policies and ruleset summary.
   - Docker state, iptables legacy/nft backend, Docker chains and forwarding behavior.
   - All cloud firewall pages; match direct droplet membership **and intersecting tags**; evaluate UDP 51820 source coverage.
   - Droplet attributes, backup enablement and actual backup policy/schedule.
   - Both websites’ listeners, health and deployment identities.
   - Proof that both deployment workflows use non-root key access with their required file/service permissions.

   The supplied weekly-backup and firewall facts remain **live-unverified**. A simple owner SSH login does not prove either website deployment workflow is safe to harden.

   Raw evidence stays under protected `$STATE_DIR`; public summaries contain placeholders, counts and pass/block results. Missing privileges or incomplete firewall enumeration produce **blocked**, not “clear.”

   **Cloud firewall handling:** preflight performs GETs only. If UDP coverage is already sufficient, perform no firewall write. If coverage is missing, stop for approval. Document a separate operator step using additive `POST /v2/firewalls/$EXISTING_FIREWALL_ID/rules`, followed by rereading and comparing the existing rules. Never use full replacement, attach another firewall, import ownership or remove/reorder other rules. DigitalOcean documents this [additive rules endpoint](https://docs.digitalocean.com/reference/api/reference/firewalls/).

   **Host policy:**

   - Validate a complete nft transaction with `nft -c`; replace only `table inet latchlane`.
   - Never flush the ruleset, overwrite `/etc/nftables.conf`, restart Docker or restart the global nftables loader.
   - Use forward policy `accept`, with explicit restrictions for traffic entering or leaving `wg0`: allow only overlay-to-overlay forwarding through `wg0`; drop other wg0 forwarding, including IPv6. Leave unrelated forwarding untouched.
   - Block TCP 22 arriving through `wg0`. Permit traffic addressed to the hub overlay address; drop other wg0 input. Public traffic retains its existing policy.
   - Enable hub forwarding only through the approved dedicated configuration; preserve an already-enabled setting.
   - Make the dedicated policy service a prerequisite of `wg-quick@wg0`; test ordering against the host’s actual firewall loaders.

   **A blocking condition:** another base chain may still drop accepted overlay traffic. Changing priority cannot solve this; nftables accepts end only their current chain, whereas drops are final. See the [nftables evaluation rules](https://netfilter.org/projects/nftables/manpage.html). If Docker or another policy blocks the relay path, stop installation. Under the stated ownership constraint, this package cannot silently add rules to those chains.

   Future Caddy can bind specifically to `10.77.0.1`. No listener, Caddy configuration or additional public ingress is deployed now.

   **Privilege boundary:**

   - Create `latchlane-admin` with the supplied public key, locked password and no Docker or unrestricted sudo membership.
   - Replace `NOPASSWD:ALL` in both installation paths with access to the root-owned wrapper only.
   - Run the wrapper using isolated Python, a fixed environment and absolute command paths; use argv-based subprocess execution without a shell.
   - Protect the wrapper, policy, sudoers, service files and `/etc/wireguard` from administrator writes.
   - Parse configuration into typed values and regenerate canonical content. Accept only the renderer’s hub grammar: fixed address/prefix/listen port, a valid private key and unique overlay `/32` peers.
   - Reject hooks, `SaveConfig`, DNS, `Table`, endpoints, arbitrary paths, unknown/duplicate fields, control characters and out-of-overlay peer routes. Never pass raw submitted content to `wg-quick`.
   - Pin the hub identity after initial installation; routine peer synchronization cannot rotate it.
   - Expose summarized handshake/service status and dedicated-table reads. Do not expose generic `wg`, `systemctl`, journals, `dump`, `showconf`, private-key or preshared-key access.

   This validation is essential because [`wg-quick` supports executable hooks](https://man7.org/linux/man-pages/man8/wg-quick.8.html).

   Before disabling root/password SSH, require console recovery, successful new-admin key login and both website deployment checks. Validate syntax and effective SSH settings, including relevant `Match` contexts, then reload SSH and retest from a second session.

   **Recovery:** serialize configuration changes with a root-owned lock. Validate before durable replacement; atomically install mode-0600 configuration and synchronize toward that durable revision. If synchronization fails, report pending rollout and retry. For revocation, never restore an older configuration containing the removed peer; stop the tunnel if removal cannot be enforced. Bootstrap failures restore only files/settings changed by that run, using the retained owner recovery channel.

3. **Package 3: Linux enrollment, setup skill and acceptance**

   **Ownership:** the admin generates keys and renders profiles. Matt’s Spark package-install approval and Deck access approval are separate gates from hub deployment.

   Modify `docs/solo-quickstart.md`, `infra/digitalocean/README.md`, `.agents/skills/latchlane-setup/SKILL.md` and its DigitalOcean/interview references. Add **new** `docs/linux-peers.md` and **new** `references/linux-peers.md`.

   Make Linux selection an explicit setup path. It must not continue into phone QR, DNS or HTTPS deployment work.

   The documented flow is:

   1. Review routes on hub, Spark and Deck, including `192.0.2.0/24`, `<IP_OR_RANGE>`, existing VPNs and the cloud VPC.
   2. Initialize this deployment with `10.77.0.0/24`; add Spark and Deck using the existing CLI.
   3. Render the hub and individual peer profiles locally.
   4. SCP protected files into private staging directories through `$HUB_SSH`, `$SPARK_SSH` and, after approval, `$DECK_SSH`. Remove transfer copies after installation. No QR, configuration contents or keys enter transcripts.
   5. Install the hub profile through the constrained wrapper.

   **Spark:** confirm Ubuntu 24.04/aarch64 and the supplied module-present fact. Wait for Matt before installing `wireguard-tools`. Install the profile root-owned at `/etc/wireguard/wg0.conf`, mode 0600, and enable `wg-quick@wg0`. Retain keepalive 25. Do not enable home forwarding or advertise home routes.

   **Steam Deck:** use NetworkManager exclusively:

   ```sh
   nmcli connection import type wireguard file "$DECK_PROFILE"
   nmcli connection modify "$DECK_CONNECTION" connection.autoconnect no
   nmcli connection up "$DECK_CONNECTION"
   ```

   Set and verify autoconnect off before manual activation. Do not use pacman or alter immutable root. NetworkManager documents that disabling [autoconnect requires manual activation](https://www.networkmanager.dev/docs/api/latest/nm-settings-nmcli.html).

   Preserve the renderer’s overlay-only `AllowedIPs`, fixed UDP 51820 and absence of DNS/default/subnet routing. Record MTU behavior before proposing any profile change.

   **Live-unverified:** Deck NetworkManager version, profile persistence across reboot/SteamOS update, outside-home connectivity, and Spark’s application-specific test interface.

Implementation should proceed in this order after separate implementation authorization:

1. Shared input contract and validation fixtures.
2. Both IaC branches, outputs and evaluated parity.
3. Shared host assets and strict wrapper tests.
4. Read-only preflight and idempotent owner installer.
5. Namespace/VM coexistence and recovery acceptance.
6. Linux docs, skill branching and enrollment acceptance.

Foundation PR #1 remains a future integration gate. Nothing here authorizes merging, implementation, GitHub changes, provisioning or device access.

The future verification commands, from repository root, are:

```sh
unset CLAUDE_CODE_OAUTH_TOKEN

test -z "$(gofmt -l cmd internal infra)"
go vet ./...
golangci-lint run ./...
go test -race ./...
bash infra/digitalocean/verify-offline.sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover \
  -s infra/digitalocean/host/tests -p 'test_*.py'
git diff --check
```

Leave `verify-offline.sh` unchanged. Add the Python check directly to CI.

On a disposable privileged Linux test VM, using the **new proposed integration tests**:

```sh
unset CLAUDE_CODE_OAUTH_TOKEN

LATCHLANE_WG_INTEGRATION=1 go test -count=1 -v \
  ./internal/e2e \
  -run '^(TestNamespaceHandshake|TestHostPolicyCoexistence)$'

LATCHLANE_HOST_INTEGRATION=1 PYTHONDONTWRITEBYTECODE=1 \
  python3 -m unittest discover \
  -s infra/digitalocean/host/tests -p 'test_host_integration.py'
```

An explicitly requested integration run must fail for missing capabilities rather than count a skip as acceptance. Adapt the existing handshake test to consume the shared dedicated policy instead of extracting `/etc/nftables.conf`.

Required automated acceptance includes:

- Existing mode: identical outputs, zero managed resources and no unintended lookups.
- Strict config rejection without command execution, file access or secret-bearing errors.
- Repeated installation without duplicate accounts, rules or service changes.
- Sentinel tables and unrelated forwarding preserved.
- Docker-style drop conflict detected; no claim that chain priority fixes it.
- Durable/live revocation, restart persistence and injected-failure recovery.

After approvals, the proposed preflight interface is:

```sh
unset CLAUDE_CODE_OAUTH_TOKEN

python3 infra/digitalocean/host/preflight.py \
  --hub-ssh "$HUB_SSH" \
  --droplet-id "$EXISTING_DROPLET_ID" \
  --firewall-id "$EXISTING_FIREWALL_ID" \
  --state-dir "$STATE_DIR" \
  --summary-only
```

Live acceptance must compare protected before/after evidence for backups, droplet attributes, firewall rules/selection, website health, deployment access, listeners, Docker and unrelated tables. Routine status checks use:

```sh
unset CLAUDE_CODE_OAUTH_TOKEN

ssh "$HUB_SSH" \
  'sudo -n /usr/local/sbin/latchlane-admin status'
ssh "$HUB_SSH" \
  'sudo -n /usr/local/sbin/latchlane-admin nft'
ssh "$SPARK_SSH" \
  'systemctl is-enabled wg-quick@wg0'
ssh "$SPARK_SSH" \
  'systemctl is-active wg-quick@wg0'
ssh "$SPARK_SSH" \
  'ping -q -c 20 -W 2 10.77.0.1'
ssh "$SPARK_SSH" \
  'ping -c 3 -M do -s 1200 -W 2 10.77.0.1'
ssh "$DECK_SSH" \
  'ping -q -c 20 -W 2 10.77.0.1'
```

Also test the reported interface MTU minus 28 bytes, peer-to-peer reachability, handshake freshness, latency and unchanged default/LAN/CGNAT routing. Reserve peer addresses from CLI output rather than assuming allocation.

For two small Spark application calls, use an operator-prepared protected curl configuration targeting Spark’s assigned overlay address, with synthetic input and bounded output:

```sh
unset CLAUDE_CODE_OAUTH_TOKEN

for attempt in 1 2
do
  curl --config "$STATE_DIR/spark-small-call.curl" \
    --fail --silent --output /dev/null --max-time 30 \
    --write-out '%{http_code} %{time_total}\n'
done
```

Report only status and timing. Deck reboot/persistence and a later outside-home test are required acceptance items; until completed, mark them pending.

The principal tradeoff is deliberate external ownership: Latchlane cannot reconcile firewall drift or resolve incompatible host policy automatically. The infra owner must maintain those prerequisites.

I reject importing the existing droplet/firewall with `ignore_changes`: it still introduces managed ownership and destructive-state risk, and does not satisfy the required boundary. The uncertainty most likely to change this recommendation is the actual Docker/host forwarding policy. If it blocks wg0 traffic and unrelated chains must remain untouched, recommend the new-droplet branch instead, subject to Matt’s separate cost and deployment approval.
