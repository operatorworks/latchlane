# Solo quickstart

Put the `latchlane` binary on your `PATH`. Choose an absolute state directory
outside every checkout, using its physical path if an ancestor has a symlink.
Real ancestors must be owned by root or the current user; nonsticky ancestors
must not be group/world writable. Choose a protected location.
Disk encryption protects the owner-only state and exports at rest. The default
overlay is `10.231.77.0/24`. Check local routing tables, VPNs, spoke networks and the
target DigitalOcean VPC. Check whether the phone can run the needed VPNs
simultaneously. The profile routes overlay IPv4 traffic only and leaves
the default route, IPv6 and resolver alone.

## Initialize and prepare public inputs

Choose `IAC=terraform` (default) or `IAC=pulumi`. Set `STATE_DIR`, `CIDR`,
`HUB_NAME`, `SSH_PUBLIC_KEY_FILE` and `ADMIN_CIDR` to the reviewed values.
Use the public egress IPv4 CIDR for SSH (prefer /32), and repeat
`--admin-cidr` for additional egress networks. Defaults are NYC3,
`s-1vcpu-2gb` and a $20 monthly cap before tax and egress. Optional flags
include `--region`, `--size`, `--max-monthly-usd` and `--alert-email`.

```sh
ll() { latchlane --state-dir "$STATE_DIR" --non-interactive "$@"; }
ll init --tier solo --iac "$IAC" --overlay-cidr "$CIDR" --json
```

Continue only after initialization succeeds and you resolve the overlap
warnings in its result.

```sh
ll infra prepare --iac "$IAC" --name "$HUB_NAME" \
  --ssh-public-key-file "$SSH_PUBLIC_KEY_FILE" --admin-cidr "$ADMIN_CIDR" --json
```

Resolve any warnings from input preparation, then follow the
[DigitalOcean deployment procedure](../infra/digitalocean/README.md#prepare-an-external-working-copy)
to snapshot the inputs, review and authorize the plan, and read
`hub_endpoint` and `overlay_hub_address`.

## Install the hub and enroll devices

Verify the SSH host key through a trusted channel and plan console recovery.
Normal Droplet Console uses SSH; it is not out-of-band recovery. The locked,
key-only admin has no local console password. For out-of-band Recovery Console
login, follow the official DigitalOcean root-password reset procedure only with
explicit operator authorization in the control panel, including the forced
password change; use the official recovery ISO procedure if needed. Keep the
password private. Repair the admin key/config with root/password SSH still
disabled. Validate sshd policy before reload, then recheck admin SSH, sudo and
firewall access.
As `latchlane-admin`, confirm `cloud-init status --wait`, `sudo -n true`,
VPC routes, `sysctl net.ipv4.ip_forward` and `sudo nft list table inet latchlane`.
Confirm TCP 22 is blocked on wg0. Compare the IaC `overlay_hub_address`
with `hub_overlay_address` from `ll peer list --json`. Set `ENDPOINT` from
`hub_endpoint`.

```sh
ll peer add phone --json
ll peer add crew --json
ll render hub --json
ll render peer crew --endpoint "$ENDPOINT" --json
```

Transfer the hub profile directly using SSH/SCP as `latchlane-admin` into
an owner-only temporary directory under umask 077. Install it as root with
mode 0600 into a temporary file in a root-owned 0700 `/etc/wireguard`, then
rename over `/etc/wireguard/wg0.conf` on the same filesystem. Remove the
transfer copy. Run `sudo systemctl enable --now wg-quick@wg0`.
Never put the config into a prompt, diagnostic transcript or screenshot.

In an unrecorded local terminal, use the official iOS or Android WireGuard
app and scan the profile.

```sh
latchlane --state-dir "$STATE_DIR" peer qr phone --endpoint "$ENDPOINT"
```

For file enrollment, use `ll peer qr phone --endpoint "$ENDPOINT" --output
"$STATE_DIR/phone.png"`. Keep the PNG protected until scanning, then remove
it and any copies. Activate the phone profile and generate traffic. Check
`sudo wg show wg0 latest-handshakes` on the hub, test overlay reachability
against a known endpoint and confirm ordinary internet still uses its normal
route. Keep HTTPS and application authentication. The hub authenticates peer
keys and forwards decrypted traffic inside the overlay. A compromised hub
or authorized peer can reach services exposed to it.

## Update and revoke

After a peer change, render a fresh hub config from the current revision.
For a lost phone, run `ll peer remove phone --yes --json` and enroll its
replacement under a new, unused name such as `phone2`. Clean up copied
profiles and QR images separately. Preserve protected canonical state.

Complete one hub update or revocation at a time. Render and stage the latest
desired revision after the previous rollout finishes. Discard any candidate
staged before a later peer change.

For a running hub, stage the candidate as `wg0.conf` in an owner-only
scratch directory whose absolute path is `SCRATCH`. Run this as root to
keep the stripped profile out of terminal output.

```sh
(umask 077 && wg-quick strip "$SCRATCH/wg0.conf" > "$SCRATCH/stripped.conf")
```

Validate `stripped.conf` with `wg setconf` on a temporary WireGuard
interface in an isolated network namespace, and remove the namespace
afterward. After validation,
atomically install the revision in `/etc/wireguard/wg0.conf` and ensure
the file and directory are durably persisted. Strip that revision to a
0600 scratch file, apply it with `wg syncconf wg0 STRIPPED_FILE`, then
remove scratch. Check live peer membership with `wg show wg0 peers`.
If synchronization fails, report pending rollout or revocation, retain the
durable revision and retry toward it using the SSH recovery path. Avoid a
rollback that would restore revoked access. Revocation is complete once
the peer is absent from persisted and live configurations. During
acceptance, restart the service once, confirm the peer remains absent and
verify the removed device loses access. On teardown, disable the tunnel
and service before removing configuration, and leave other VPNs alone.

## Connect your phone to Crew

Use an existing trusted HTTPS hostname that resolves on the phone to
the Crew server's Latchlane overlay IPv4 address. Transfer the protected
Crew profile directly, install it using the server's WireGuard tooling
and verify its overlay address and hub handshake. The existing HTTPS
listener and host firewall must admit the phone on TCP 443 over WireGuard.
The Crew loopback gateway stays behind that HTTPS listener.

Use a certificate valid for the hostname and trusted by the phone. An
operator-owned resolver can return the overlay address, or an existing
A record can use the private address if the phone's resolver permits it.
DNS rebinding protection may strip private answers. When existing
certificate tooling needs to issue for an overlay-only hostname, a method
such as DNS-01 avoids public ingress. The operator supplies DNS, the HTTPS
listener, trusted certificate and existing Crew configuration.

With the phone tunnel enabled, open the trusted HTTPS server address
with normal certificate validation, pair with a fresh ten-minute
invitation and open a Crew view. Confirm the phone resolves the hostname
to the Crew overlay IP and use overlay-only reachability or correlated
WireGuard and overlay-side evidence to verify the route. Disable the
phone tunnel and confirm the endpoint fails with no other route to the
overlay. Keep the invitation, keys and profiles out of transcripts.

An existing working public HTTPS Crew endpoint remains a fallback. It
uses the phone's normal route and preserves its existing public exposure.
Only the verified overlay path satisfies over-tunnel acceptance.
