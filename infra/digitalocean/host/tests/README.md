# Offline and disposable-guest verification

Local offline checks require bash, zsh and an OpenSSH server binary for isolated
`sshd -G -T` configuration parsing; CI supplies zsh and openssh-server explicitly.
Those parser tests use only scratch configs, never start/connect/reload a daemon,
and require no privileged runtime directory.
Normal CI runs the Python unit suite with integration disabled. It tests strict
renderer grammar, repeated peers, directive/key/address rejection, scoped policy,
fixed sudo verbs, file/directory fsync failures, interrupted replacement,
revocation quiescence, cloud rule semantics/pagination, evidence permissions,
request fingerprints/freshness, SSH validation restoration, and action inspection.
Go also passes actual renderer output to isolated Python and compares every
cloud-init asset byte against the shared manifest. Evaluated Terraform tests use
only mock providers, including a mock apply to expose resolved lookup state.

Privileged acceptance is **pending until executed in approved disposable VMs**.
Never run installer integration on a workstation, shared host, Spark or Deck.
The explicit integration flag fails on missing tooling/privileges. Tests that
are disabled in ordinary CI do not count as privileged acceptance.

Use fresh Ubuntu 24.04 systemd VMs, with Python 3.12+, kernel WireGuard, iproute2,
wireguard-tools, nftables, sudo, OpenSSH client/server, curl, Go and Docker
already supplied by the VM owner. The owner must also provide already-loaded
or built-in nf_tables/nfnetlink before the first read-only probe; prerequisite
setup is separate from that probe and requires its own approval. No test installs system packages or pulls
images. The stock SSH service must be running; start with Docker installed but stopped, nftables'
global loader disabled and no pre-existing latchlane accounts/assets. A disabled
packaged UFW oneshot can remain active/enabled only with the narrow verified
inert recipe described in the existing-hub runbook. Preload
`latchlane-test:local` containing busybox httpd/ping and a default index.html.
Only a disposable guest owner creates root-owned 0600
`/run/latchlane-disposable-vm` containing `latchlane-disposable-vm-v1`.
The harness additionally requires `systemd-detect-virt --vm`.

Run the Go namespace suite first, then the host suite, serially. Launch the
host command below inside the guest through authenticated owner SSH and owner
sudo; the runner must descend from the active stock `ssh.service` listener.
Console-root invocation fails before fixture mutations. Supply only the
explicit approved test flags to sudo; do not forward the general environment:

```sh
LATCHLANE_WG_INTEGRATION=1 go test -count=1 -v ./internal/e2e \
  -run '^(TestNamespaceHandshake|TestHostPolicyCoexistence)$'
LATCHLANE_DOCKER_BACKEND=nftables LATCHLANE_HOST_INTEGRATION=1 \
  PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover \
  -s infra/digitalocean/host/tests -p 'test_host_integration.py'
```

Use a second fresh VM configured by its owner with the actual Docker iptables
backend, with IPv4 forwarding initially disabled, and run the same host suite
with `LATCHLANE_DOCKER_BACKEND=iptables`.
The actual reported backend must match; inability to identify it is a failure,
not a substitute simulated backend. This entry runs only the dedicated test_00
conflict check: Docker starts before any Latchlane install enables forwarding.
The test independently requires an actual IPv4 FORWARD DROP and every other
preflight condition to pass, then proves rejection preserves files/accounts and
both foreign policy inventories. The nftables entry runs the ordinary lifecycle
and relay tests. An incompatible real drop policy must block
installation without any Docker-chain workaround. The compatible backend path
runs relay traffic through root-namespace wg0 with live Docker chains, rejects
routes to/from a real container, and preserves container HTTP health/foreign
policy. The namespace suite separately proves sentinel-table preservation,
repeated first/rerun policy load, unrelated forwarding, peer relay, wg0 SSH
blocking, reverse-path/IPv6 denial and independent foreign-drop behavior.

Host tests use synthetic cloud/metadata approval fixtures only. They prove the
first-install account path, repeat install file/mtime stability, protected
parents, actual restricted sudo denial, SSH second sessions with separate owner
repair, two non-root fixture deployment identities, durable revoke/restart,
active-unit/missing-wg0 status and policy reload failure isolation. Synthetic
site deploys and mock cloud approval are fixture evidence, not real websites or
cloud acceptance. The suite intentionally leaves owned guest assets/accounts
for private inspection; discard the VM afterward.

The following additional guest acceptance remains manual and must be recorded
before privileged acceptance is claimed: reboot with tunnel enabled; verify
policy loads before wg0, scoped traffic/SSH denial, owner/admin/site logins and
Docker/container/web/deployment continuity; inject installer failure at each
owned-file/policy/sudoers/SSH reload phase and verify journal recovery without
restoring revoked peers. Exercise the installed-version nft transaction on first
install/rerun and prove module/legacy-table inventories stay unchanged under the
fixed read-only probe. Unit fault injection alone cannot establish these guest
properties. Do not mark unrun matrix entries or reboots passed.

New-host NoCloud boot is a separate gated scenario. On the workstation prepare
public new-mode inputs using distinct owner/routine public key files, then set
`LATCHLANE_NOCLOUD_PREPARE=1`, `LATCHLANE_NOCLOUD_DIR` (an external empty 0700
directory) and `LATCHLANE_NOCLOUD_INPUTS`, and run
`go test -count=1 ./infra/digitalocean -run '^TestPrepareNoCloudFixture$'`.
This writes public `user-data` and `meta-data` only. The owner supplies and boots
a disposable Ubuntu 24.04 guest with that NoCloud seed; no VM provisioner is
included. Never put private keys into the seed. Run twice in distinct guests:
a cold socket-activated SSH service (`inactive` receipt) and an owner-prepared
image with SSH active before cloud-final (`active` receipt). Do not log in before
the cold receipt is written. Supply packages/image repositories independently.

Inside each owner-booted guest, establish the existing protected disposable VM
marker and private fixture key/trust paths externally, then explicitly set
`LATCHLANE_NEWHOST_BOOT=1`, `LATCHLANE_BOOT_SSH_STATE=inactive` (or `active`),
`LATCHLANE_BOOT_OWNER_KEY`, `LATCHLANE_BOOT_ROUTINE_KEY` and
`LATCHLANE_BOOT_KNOWN_HOSTS`. Run `python3 -IB -m unittest discover -s
infra/digitalocean/host/tests -p test_newhost_boot.py`. Missing prerequisites
fail the explicit scenario; default CI skips it. Credentials stay external,
are passed only as file paths, and command output is captured without logging.
This verifies actually booted rendered cloud-init, owner repair, restricted
routine sudo and rejection of the provisioning/owner key for routine login.
NoCloud is not DigitalOcean metadata-key acceptance; live acceptance G and
actual cloud metadata/provisioning-key behavior remain pending.

The Docker matrix has independent expectations: the fresh native nftables guest
with forwarding already enabled by installation must be compatible and must run
the real two-spoke relay and directional boundary controls. The classic iptables
guest with its default conflicting FORWARD policy must block installation.
A fixture that differs from its declared expectation fails; the classifier does
not select the expected result. Do not modify Docker's rules/daemon to obtain a
pass. Published HTTP and destination request counters distinguish latchlane's
boundary from Docker's direct-container isolation; the reverse direction uses
its own observed request counter. Only the test-owned table is removed for
positive controls, and foreign tables remain intact.

Launch the host integration suite from an authenticated established owner SSH
session through the guest's active stock `ssh.service`, then use owner sudo
with the explicitly approved fixture environment. A bare VM-console root
launch is unsupported: the unittest process itself must descend from the
service listener. Child localhost SSH checks do not establish that provenance.
The suite checks the actual serving recipe/ancestry before creating fixture
accounts, keys, files or policy. Do not bypass this check or mock it in positive
integration. Preserve the synthetic metadata patch inside that invocation.
Actual guest acceptance remains separately approved and pending.
