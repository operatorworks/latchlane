# User request (verbatim except privacy substitutions)

Use the implementation-plan skill at $IMPLEMENTATION_PLAN_SKILL (read it and its references fully, and follow $TRUSTED_AGENTS_GUIDANCE). Plan name: existing-droplet-linux-peers. Write the plan under .agents/plans/existing-droplet-linux-peers/.

Repository: operatorworks/latchlane, this checkout, currently on feat/solo-foundation (PR #1, solo foundation, not yet merged). Create branch plan/existing-droplet-linux-peers from feat/solo-foundation (53ddce1).

Panel routing: the skill's Grok proposal/refinement seat is filled by agy (run agy --print ... with the same prompt the seat would get, from the repo root, normal tools), not the Grok CLI. Opus via claude, Sol via codex. Always unset CLAUDE_CODE_OAUTH_TOKEN. Never modify the skill's helper scripts. If agy fails twice, record that seat as pending and mark the plan Blocked rather than substituting.

Application context (standing defaults, already confirmed; do not ask): has_active_users=false, backward_compatibility_required=false, feature flags not applicable.

Goal: latchlane is to replace Tailscale for Matt, who is running out of Tailscale seats. The first user is his Steam Deck (SteamOS 3, Arch-based, read-only root by default, NetworkManager present), which must reach his DGX Spark (aarch64 Ubuntu 24.04, at home) from outside the home for game playtests, through a DigitalOcean WireGuard hub. Context and gap analysis: read $GAP_ANALYSIS and $LIVE_FOLLOWUPS.

Plan packages 1-3 from that analysis:

1. Existing-droplet hub mode in Terraform AND Pulumi Go, kept at parity (with parity tests):
   - Look up an existing droplet (data source) instead of creating one; keep region/size inputs for the new-droplet path.
   - The shared droplet already has a DigitalOcean cloud firewall (SSH limited to the owner's home IP, 443 open). Add UDP 51820 to THAT existing firewall; never create or attach a new firewall in this mode. UDP 51820 is already open there with no listener, so the firewall step must be a no-op when the rule already exists, and must not remove or reorder the firewall's other rules. Plan how Terraform/Pulumi can do this without taking ownership of or replacing the existing firewall (e.g. a firewall-rule resource or a documented operator step), and state the tradeoff.
   - Leave droplet backups exactly as they are: the shared droplet has weekly backups enabled and the current IaC sets backups=false on droplets it creates. Existing-droplet mode must not manage or change droplet attributes.
   - Install and configure the hub over SSH with an idempotent script instead of cloud-init. It must NOT flush nftables: create/replace only a dedicated table (e.g. table inet latchlane), never touch other tables or Docker's chains. Leave Caddy's ports alone: Caddy will later share the host and serve $SITE_A only to latchlane peers, so keep nftables changes scoped to latchlane's own table and wg0, and make sure the design can later allow wg0 -> Caddy on the host without opening Caddy publicly.
   - Preflight checks (read-only) before any change: existing ruleset summary, cloud firewalls on the droplet and whether UDP 51820 is present, listeners on UDP 51820, ip_forward, Docker presence, backups state, OS compatibility.
   - Coexistence with Docker and the websites ($SITE_A, $SITE_B) on the shared droplet.
   - Turning off root and password SSH login is acceptable: the $SITE_B deploys use a dedicated non-root key user; $SITE_A is still being checked, so make that a preflight/verification item.
   - Add an optional extra-tags input (follow-up 3), at parity. In existing-droplet mode, avoid retagging in ways that change which firewalls apply.
   - Any apply or droplet change needs the owner's OK; the plan describes steps but nothing is applied.

2. Restrict latchlane-admin sudo: today cloud-init grants latchlane-admin NOPASSWD:ALL. Keep the dedicated latchlane-admin user with our SSH key, no root login, and replace full sudo with a restricted sudoers rule or a small root-owned wrapper allowing only the WireGuard hub operations (install/sync wg0.conf, systemctl for wg-quick@wg0, wg show, reading the latchlane nftables table). Cover both new-droplet and existing-droplet paths, at parity.

3. Linux peer onboarding docs and a skill:
   - Spark as always-on home spoke using wg-quick@wg0 (wireguard-tools install on the Spark is waiting on Matt's approval; the kernel module is present). Outbound to the hub with PersistentKeepalive, no home port forwarding.
   - Steam Deck using NetworkManager: nmcli connection import type wireguard file <name>.conf, autoconnect off, no pacman installs, respecting the immutable root.
   - Key generation on the admin machine and delivery by file over scp (not QR) for Linux peers.
   - Verification checklist: handshake, overlay ping, MTU probe, latency.
   - Address range: set the overlay explicitly to 10.77.0.0/24 for this deployment (repo default is 10.231.77.0/24; 10.77.0.0/24 is accepted by current validation). LAN is 10.0.0.0/24; Tailscale/NetBird use 100.64/10.

Include live integration testing on the Spark (small calls, never print secrets), and note what must wait for approvals (Matt's OK via the infra owner for any apply, Matt's wireguard-tools install, access to the Steam Deck).

Privacy: do NOT put any IP addresses (other than the overlay ranges above and documentation ranges), hostnames, droplet names, droplet IDs or home-directory paths in any plan file or commit. Use placeholders.

Deliver: follow the skill through Ready or Blocked. Commit only .agents/plans/existing-droplet-linux-peers/ on branch plan/existing-droplet-linux-peers with author and committer Matt Spurlin <mattsp1290@gmail.com>. Do NOT push, do not open a PR, do not change GitHub, do not implement the plan, do not provision anything. Leave the worktree clean.
When finished write $PLAN_REPORT with the branch, commit SHA, plan status (Ready/Blocked), seat statuses, and a short summary; end it with the line PLAN-DONE. If you must stop, write PLAN-BLOCKED.md instead.
