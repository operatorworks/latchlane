# Linux peers: Spark and Steam Deck

These are approval-gated operator procedures. All real-device checks remain
pending until executed on those devices. Use the
[existing hub runbook](existing-droplet-hub.md), with `10.77.0.0/24` explicitly
initialized and the repository default unchanged. Check LAN `192.0.2.0/24`,
CGNAT `100.64.0.0/10`, VPC, Docker and concurrent VPN routes on every device.
Keep Tailscale available until separately approved cutover. No subnet export,
home port forwarding, default route, DNS change or alternate UDP port is needed.

Keys are generated only by the admin machine's existing `peer add` command.
Use encrypted owner-only external `$STATE_DIR`. Set `$ENDPOINT` privately from
IaC `hub_endpoint`, fixed UDP 51820. Never print configs, private keys, endpoint
inventories or QR images into a transcript. Spark and Deck use files, not QR.
Record addresses from `peer list`; never assume allocation order.

## Admission and transfer order

```sh
latchlane_cli() { latchlane --state-dir "$STATE_DIR" --non-interactive "$@"; }
latchlane_cli peer add spark --json
latchlane_cli peer list --json
latchlane_cli render hub --json
latchlane_cli render peer spark --endpoint "$ENDPOINT" --json
```

Install Spark membership on the hub using the restricted wrapper flow in the
[quickstart](solo-quickstart.md#install-the-hub-and-enroll-devices). Then add Deck:

```sh
latchlane_cli peer add deck --json
latchlane_cli render peer deck --endpoint "$ENDPOINT" --json
```

**Withhold the next hub render/install until Deck autoconnect is verified off.**
This prevents traffic during NetworkManager import, which can activate a new
profile. If already admitted, obtain approval for full retirement: run
`latchlane_cli peer remove deck --yes --json`, render/install the revocation on the hub,
and verify exclusion. Removal permanently retires that name/key and deletes
its export. Deactivate the retired NM UUID and, after verifying its identity,
remove only that retired connection under the same approval. Create a fresh
unique name, for example `latchlane_cli peer add deck-next --json`,
then render that peer's fresh profile. Keep its hub membership withheld until
import is verified inactive with autoconnect off. Never reuse the retired
profile/name, edit generated profiles by hand, or invent a key on Deck.

Use verified SSH to create a 0700 destination staging directory under umask 077.
Transfer from a 0600 source with `scp -p`, verify 0600 permissions before use,
then delete destination transfer copies after successful installation. Keep
canonical state/rendered profiles for future management. Use private parameters
for source/destination paths; never paste profile bytes into command arguments.
Do not scp unreviewed local files to privileged destinations directly.

## Spark

Revalidate Ubuntu 24.04/aarch64, kernel WireGuard, missing tools, existing wg0
ownership, routes and current forwarding with small read-only calls. Planning
observations have not been reconfirmed. Inventory wildcard/overlay listeners and
obtain Matt's acceptance of services reachable by all enrolled peers before
activation. The overlay adds no peer ACL product.

Matt must separately approve tools installation before the owner runs:

```sh
sudo apt-get install --no-install-recommends wireguard-tools
```

After the distinct profile/service-change approval, verify SSH identity, stage
the Spark file, and verify its mode. Refuse activation if wg0 belongs to another
connection. With `$SPARK_PROFILE` naming only the protected staged file:

Before running this first-enrollment block, the owner must inventory dormant
`wg0` definitions in **both** NetworkManager and systemd-networkd, including
vendor, runtime and persistent sources and any generated netplan configuration.
Use read-only `nmcli -f UUID,TYPE,NAME connection show` and inspect each UUID's
`connection.interface-name` with `nmcli -g connection.interface-name connection
show uuid "$UUID"`; do not request secrets. Review networkd `.netdev`/`.network`
definitions under `/etc/systemd/network`, `/run/systemd/network` and
`/usr/lib/systemd/network` (including drop-ins/generators). An inactive manager
does not prove the absence of dormant definitions. A missing/unavailable tool,
unreadable source, unknown generated state or uncertain match requires owner
review; do not infer that an inventory is empty. Any definition that creates or
claims `wg0` blocks enrollment. Do not delete/change profiles or activate either
manager. Set `SPARK_OTHER_CONTROLLERS_REVIEWED=yes` only after the owner records
complete clear inventories privately; otherwise leave it unset. The executable
Before setting that prerequisite, also privately record complete read-only
firewall collision inventories for the packaged wg-quick teardown: **any nft
family table named `wg-quick-wg0`**, and IPv4/IPv6 legacy rules with comment
`wg-quick(8) rule for wg0`. Include nft and both legacy backends, with complete
unfiltered inventories and before/after facility/table consistency. Distinguish
proven unloaded/absent backends from failed or unreadable inventories, including
loaded or built-in facilities; never autoload modules or use table-specific
commands to obtain proof. Any match, change, truncation, unavailable backend
without proven absence, or unknown result blocks for separate owner
reconciliation. Do not delete or adopt a matching object. Set
`SPARK_FIREWALL_COLLISIONS_REVIEWED=yes` only after recording complete clear
inventories, and revalidate them before approved owned recovery or updates that
can invoke packaged teardown. Profile and unit ownership alone cannot authorize
deletion of foreign firewall objects selected by these names/comments.

The block checks these explicit owner prerequisites and the wg-quick/runtime facts;
it does not automatically parse every manager's configuration.

```sh
(
test "$SPARK_OTHER_CONTROLLERS_REVIEWED" = yes &&
test "$SPARK_FIREWALL_COLLISIONS_REVIEWED" = yes &&
test -f "$SPARK_PROFILE" && test ! -L "$SPARK_PROFILE" && test -O "$SPARK_PROFILE" &&
test "$(stat -c %a "$SPARK_PROFILE")" = 600 &&
spark_storage=$(sudo /usr/bin/python3 -I -B <<'PYTHON'
import os
import stat

for path in ("/", "/etc"):
    info = os.lstat(path)
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or
            info.st_gid != 0 or info.st_mode & 0o022):
        raise SystemExit("unsafe storage parent")
try:
    info = os.lstat("/etc/wireguard")
except FileNotFoundError:
    print("missing")
else:
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or
            info.st_gid != 0 or stat.S_IMODE(info.st_mode) != 0o700):
        raise SystemExit("unsafe existing storage")
    print("owned")
PYTHON
) &&
case "$spark_storage" in owned|missing) true ;; *) false ;; esac &&
sudo test ! -e /etc/wireguard/wg0.conf && sudo test ! -L /etc/wireguard/wg0.conf &&
sudo test ! -e /etc/systemd/system/wg-quick@wg0.service &&
sudo test ! -L /etc/systemd/system/wg-quick@wg0.service &&
sudo test ! -e /etc/systemd/system/wg-quick@wg0.service.d &&
sudo test ! -L /etc/systemd/system/wg-quick@wg0.service.d &&
sudo test ! -e /sys/class/net/wg0 &&
unit_state=$(sudo systemctl show wg-quick@wg0.service --property=LoadState,ActiveState,UnitFileState,FragmentPath,DropInPaths) &&
printf '%s\n' "$unit_state" | grep -qx 'LoadState=loaded' &&
printf '%s\n' "$unit_state" | grep -qx 'ActiveState=inactive' &&
printf '%s\n' "$unit_state" | grep -qx 'DropInPaths=' &&
printf '%s\n' "$unit_state" | grep -qx 'UnitFileState=disabled' &&
printf '%s\n' "$unit_state" | grep -Eqx 'FragmentPath=/(usr/)?lib/systemd/system/wg-quick@.service' &&
case "$spark_storage" in
  missing) sudo install -d -o root -g root -m 0700 /etc/wireguard ;;
  owned) true ;;
  *) false ;;
esac &&
sudo install -o root -g root -m 0600 "$SPARK_PROFILE" /etc/wireguard/wg0.conf &&
sudo systemctl start wg-quick@wg0 &&
sudo systemctl is-active --quiet wg-quick@wg0 &&
sudo systemctl enable wg-quick@wg0 &&
sudo systemctl is-enabled --quiet wg-quick@wg0 &&
rm -- "$SPARK_PROFILE"
)
```

This is first enrollment only: any dormant profile, symlink, local override,
enabled/active interface or unknown/failed command blocks it. Inventory runtime
and vendor drop-ins too (`systemctl show -p DropInPaths`); require none before
first enrollment. For an owned update, obtain separate approval, verify the
previous protected profile and unit ownership, stop the owned unit, then use a
conditional copy/cleanup/start sequence after successful publication. Never
use first enrollment to overwrite an existing connection.

A failed start leaves the protected stage and newly installed root-owned
`/etc/wireguard/wg0.conf` (and possibly its newly created directory), and may leave
the fixed unit failed. It does not enable boot activation. Failed start, enable
or confirmation leaves enrollment pending approved recovery;
retain the stage and do not retry first enrollment blindly. With separate owner
approval for recovery, first prove from this attempt's first-enrollment checks
that it created the profile, and retain its protected stage. Set
`$SPARK_FIRST_ENROLLMENT_RECOVERY_APPROVED=yes` only for that approved recovery:

```sh
(
test "$SPARK_FIRST_ENROLLMENT_RECOVERY_APPROVED" = yes &&
test "$SPARK_FIREWALL_COLLISIONS_REVIEWED" = yes &&
check_spark_profile() {
  test -f "$SPARK_PROFILE" && test ! -L "$SPARK_PROFILE" && test -O "$SPARK_PROFILE" &&
  test "$(stat -c '%a:%h' "$SPARK_PROFILE")" = 600:1 &&
  test -d "$(dirname -- "$SPARK_PROFILE")" && test ! -L "$(dirname -- "$SPARK_PROFILE")" &&
  test -O "$(dirname -- "$SPARK_PROFILE")" &&
  test "$(stat -c %a "$(dirname -- "$SPARK_PROFILE")")" = 700 &&
  sudo test -d /etc/wireguard && sudo test ! -L /etc/wireguard &&
  test "$(sudo stat -c '%u:%g:%a' /etc/wireguard)" = 0:0:700 &&
  sudo test -f /etc/wireguard/wg0.conf && sudo test ! -L /etc/wireguard/wg0.conf &&
  test "$(sudo stat -c '%u:%g:%a:%h' /etc/wireguard/wg0.conf)" = 0:0:600:1 &&
  sudo cmp -- "$SPARK_PROFILE" /etc/wireguard/wg0.conf
} &&
unit_state=$(sudo systemctl show wg-quick@wg0.service --property=LoadState,FragmentPath,DropInPaths,NeedDaemonReload) &&
printf '%s\n' "$unit_state" | grep -qx 'LoadState=loaded' &&
printf '%s\n' "$unit_state" | grep -qx 'DropInPaths=' &&
printf '%s\n' "$unit_state" | grep -qx 'NeedDaemonReload=no' &&
printf '%s\n' "$unit_state" | grep -Eqx 'FragmentPath=/(usr/)?lib/systemd/system/wg-quick@.service' &&
check_spark_profile &&
sudo systemctl stop wg-quick@wg0 &&
sudo test ! -e /sys/class/net/wg0 &&
sudo systemctl disable wg-quick@wg0 &&
sudo systemctl reset-failed wg-quick@wg0 &&
check_spark_profile &&
sudo rm -- /etc/wireguard/wg0.conf
)
```

Remove `/etc/wireguard` with `sudo rmdir -- /etc/wireguard` only with explicit
proof this attempt created it (`spark_storage=missing` in its reviewed inventory)
and it is still the owned empty directory. If that evidence was not retained,
preserve the directory. Preserve every pre-existing profile, packaged unit and
other controller. Re-inventory all first-enrollment prerequisites and obtain
approval before a new activation; the retained stage is not automatically retried.

Spark uses its existing owner sudo, not the hub wrapper. Do not alter its
ip_forward value or disable forwarding; existing workloads may require it.
Verify active/enabled service, address, route and keepalive 25. In an approved
window verify restart/reboot persistence. Outbound keepalive maintains NAT;
no home router changes are needed.

## Steam Deck

Device access is pending. In local Desktop Mode verify SteamOS and NM versions,
kernel capability, `nmcli connection import type wireguard` support, available
interface name, protected persistent NM storage and polkit/admin authority.
Obtain local authorization as needed. Do not install packages with pacman,
change steamos-readonly or use a wg-quick service on Deck. Inventory listeners
and approve peer exposure before activation.

Stage the profile as `ll-deck.conf`: the filename must end in `.conf`, and
its stem must be a valid unused interface name of at most 15 bytes. Check both
existing interfaces and connections before selecting the stem. Keep a protected before/after
UUID inventory. With hub admission withheld, run locally:

```sh
DECK_UUID= && DECK_ATTEMPT= &&
umask 077 &&
DECK_ATTEMPT=$(mktemp -d "${TMPDIR:-/tmp}/latchlane-deck.XXXXXXXXXX") &&
DECK_UUID=$(
  python3 -I -B - "$DECK_PROFILE" <<'PYTHON' &&
import os, re, stat, sys
from pathlib import Path
p = Path(sys.argv[1])
s, d = p.lstat(), p.parent.lstat()
assert stat.S_ISREG(s.st_mode) and s.st_uid == os.geteuid() and stat.S_IMODE(s.st_mode) == 0o600 and s.st_nlink == 1
assert stat.S_ISDIR(d.st_mode) and d.st_uid == os.geteuid() and stat.S_IMODE(d.st_mode) == 0o700
assert p.suffix == ".conf" and re.fullmatch(r"[A-Za-z0-9_-]{1,15}", p.stem)
PYTHON
  nmcli -g UUID connection show > "$DECK_ATTEMPT/before" &&
  LC_ALL=C nmcli connection import type wireguard file "$DECK_PROFILE" > "$DECK_ATTEMPT/import" &&
  nmcli -g UUID connection show > "$DECK_ATTEMPT/after" &&
  python3 -I -B - "$DECK_ATTEMPT" <<'PYTHON'
import os, re, stat, sys
from pathlib import Path
p = Path(sys.argv[1])
s = p.lstat()
assert stat.S_ISDIR(s.st_mode) and s.st_uid == os.geteuid() and stat.S_IMODE(s.st_mode) == 0o700
def evidence(name):
    f = p / name
    s = f.lstat()
    assert stat.S_ISREG(s.st_mode) and s.st_uid == os.geteuid() and stat.S_IMODE(s.st_mode) == 0o600 and s.st_nlink == 1
    assert s.st_size <= 65536
    fd = os.open(f, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(stream.fileno())
        assert (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns) == (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns)
        raw = stream.read(65537)
        final = os.fstat(stream.fileno())
    assert (opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns) == (final.st_size, final.st_mtime_ns, final.st_ctime_ns)
    assert len(raw) <= 65536
    return raw.decode("utf-8")
def inventory(name):
    values = evidence(name).splitlines()
    assert len(values) == len(set(values))
    assert all(re.fullmatch(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", v) for v in values)
    return set(values)
before, after = inventory("before"), inventory("after")
assert before <= after and len(after - before) == 1
added = (after - before).pop()
receipt = evidence("import")
# Supported nmcli C-locale success receipt: exactly one bounded line/UUID.
match = re.fullmatch(r"Connection '[^\r\n]*' \(([0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})\) successfully added\.\n?", receipt)
assert match and match[1] == added
print(added)
PYTHON
) &&
test -n "$DECK_UUID" &&
nmcli connection modify uuid "$DECK_UUID" connection.autoconnect no &&
{ nmcli connection down uuid "$DECK_UUID" > "$DECK_ATTEMPT/down" 2>&1 || true; } &&
nmcli -g UUID connection show --active > "$DECK_ATTEMPT/active" &&
python3 -I -B - "$DECK_ATTEMPT/active" "$DECK_UUID" <<'PYTHON' &&
import os, re, stat, sys
from pathlib import Path
p = Path(sys.argv[1])
s = p.lstat()
assert stat.S_ISREG(s.st_mode) and s.st_uid == os.geteuid() and stat.S_IMODE(s.st_mode) == 0o600 and s.st_nlink == 1
values = p.read_text().splitlines()
assert len(values) == len(set(values))
assert all(re.fullmatch(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", v) for v in values)
assert sys.argv[2] not in values
PYTHON
DECK_AUTOCONNECT=$(nmcli -g connection.autoconnect connection show uuid "$DECK_UUID") &&
test "$DECK_AUTOCONNECT" = no
```

Require this entire block to succeed. The final comparison requires autoconnect
to be `no`. Retain the protected attempt directory and inventories for review.
Import may have activated the connection;
an already-inactive `down` result is acceptable only after verifying inactive
state. On import or inventory failure stop without modifying any connection. On modify,
down or verification failure, keep hub admission withheld and stop for owner
recovery. Only with separate documented recovery approval may the owner act on
the exactly one proven new UUID in this attempt’s protected inventories; if that
receipt/inventory proof is unavailable, mismatched or ambiguous, retain all connections for reconciliation. Do not delete by an ambiguous name, delete unrelated profiles, disable
global networking or proceed with an unknown UUID. NM stores its profile with
normal protected privileges. Remove the staged file only after successful
import/verification; immutable root remains enabled.

Verify the new UUID is absent from `nmcli -t -f UUID connection show --active`
and autoconnect is `no`. Render the fresh active peer membership and follow the
[quickstart](solo-quickstart.md#install-the-hub-and-enroll-devices) checked
install → enable → start → status rollout. Use `sync` only for the documented
`rollout_pending`/`replaced_durability_uncertain` recovery. Retired identities
remain excluded. For `intended_revision_unconfirmed`, follow the quickstart's
current intended candidate recovery; do not start/sync old membership. For playtests:

```sh
nmcli connection up uuid "$DECK_UUID"
nmcli connection down uuid "$DECK_UUID"
```

Verify overlay-only routing, keepalive 25, unchanged DNS/default/LAN/CGNAT
routes, autoconnect off after reboot and profile persistence after a SteamOS
update when access permits. Documentation does not prove actual Deck version
behavior. See [NM import](https://networkmanager.dev/docs/api/latest/nmcli.html)
and [autoconnect](https://www.networkmanager.dev/docs/api/latest/nm-settings-nmcli.html).

## Later live acceptance

Keep date, source/input hashes, platform versions and timings in owner-only
evidence. Record status/ages/counts, never profiles or key-bearing `showconf`/
`dump`. Mocks/local namespaces do not satisfy this checklist.

1. Generate traffic; hub `sudo -n /usr/local/sbin/latchlane-admin show` must report
   a fresh nonzero handshake within 120 seconds and increasing counters. On
   Spark reduce `wg show wg0 latest-handshakes` to age/pass locally. Deck may use
   hub evidence if wg tools are absent; do not install them just for this check.
   Attribute that observation to Deck: pause traffic on every other enrolled peer
   and disconnect their tunnels during an approved observation window. Keep Deck
   disconnected for the baseline too. Wait more than 120 seconds and record hub `show` with zero fresh handshakes and stable
   counters. Then connect Deck alone, generate the Deck-origin overlay pings in
   step 2, and record a new fresh handshake plus counter increases within 120
   seconds. Keep the other peers isolated throughout both observations, then
   restore their prior connection state. Record only aggregate counts, ages and
   pass/fail. If other activity cannot be isolated or the baseline cannot be
   established, leave Deck handshake acceptance pending; aggregate Spark activity
   cannot establish it. Repeat this attributed check outside home.
2. On each device run `ping -q -c 20 -W 2 10.77.0.1`, then ping the other peer's
   privately recorded address. Check tunnel routes, unchanged default/LAN/CGNAT
   routes/DNS and ordinary internet. Verify hub TCP 22 over wg0 fails while owner
   SSH still works. No forwarding to public/VPC/Docker is permitted.
3. Read actual interface MTU. Probe `ping -M do -c 3 -W 2 -s 1200 "$PEER_OVERLAY"`
   then payload MTU minus 28 (1392 only at MTU 1420). Reduce in bounded steps to
   find a working payload. Record largest successful payload/loss; failure at a
   larger size alone does not establish an ideal MTU. Have the owner review and
   retest any peer-specific adjustment; do not redesign renderer defaults.
4. Record loss/min/avg/max and hub-detour latency. Matt judges playtest usability
   against a privately recorded target; no latency SLO is implied. Check shared
   hub CPU, containers and website/deployment health during the small test.
5. Make two small Spark calls from an enrolled overlay source. The owner supplies
   a safe health/test interface and synthetic input; no model/workload is assumed.
   Protect `$STATE_DIR/spark-small-call.curl` with an explicit overlay destination,
   `noproxy=*`, bounded body and connect timeout. Confirm the route uses the calling device’s tunnel interface: `wg0` on another enrolled `wg-quick@wg0`
   peer (or hub), or the selected imported stem (for example `ll-deck`) associated with the approved
   NetworkManager UUID on Deck. Spark is the destination:

   ```sh
   curl --disable --config "$STATE_DIR/spark-small-call.curl" --fail --silent \
     --output /dev/null --max-time 30 --max-filesize 65536 \
     --write-out '%{http_code} %{time_total}\n'
   ```

   Report status/time only. Stop on unexpected work or failure; no benchmark or
   public endpoint substitute. Keep payloads and credentials out of transcripts.
6. Repeat handshake, peer ping, MTU, latency and the two calls from the actual
   Deck outside home. Connect games by assigned overlay IP: broadcast/multicast
   discovery does not traverse this relay. UDP-blocking networks are a limitation;
   alternate ports remain deferred.
7. Revoke a disposable peer, install/sync, confirm durable/live membership absence,
   restart and prove access remains denied. Disconnect Deck and verify autoconnect
   remains off. Tailscale seat removal needs later separate approval.
