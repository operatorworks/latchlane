"""Fixed, root-owned WireGuard administration entry point; never log input."""
import base64
from contextlib import contextmanager
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import stat
import subprocess
import sys
import tempfile
import time

ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C"}
VERBS = ("install", "sync", "start", "stop", "restart", "enable", "disable", "status", "show", "nft")
CONFIG = "/etc/wireguard/wg0.conf"
POLICY = "/etc/latchlane/hub.json"
ROLLOUT = "/etc/latchlane/rollout.json"
SCRATCH = "/run/latchlane"
UNIT = "wg-quick@wg0.service"


class Rejected(Exception):
    pass


def run(argv, data=None, check=True):
    result = subprocess.run(argv, input=data, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, env=ENV, timeout=30, check=False)
    if check and result.returncode:
        raise Rejected("command_failed")
    return result


def key(value):
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, TypeError):
        raise Rejected("invalid_key") from None
    if len(raw) != 32 or base64.b64encode(raw).decode() != value or not any(raw):
        raise Rejected("invalid_key")
    return value


def parse(raw, policy):
    if len(raw) > 65536:
        raise Rejected("config_too_large")
    try:
        text = raw.decode("ascii")
    except UnicodeError:
        raise Rejected("invalid_encoding") from None
    if any(ord(c) < 32 and c != "\n" for c in text) or any(ord(c) == 127 for c in text):
        raise Rejected("invalid_control")
    sections = []
    for line in text.splitlines():
        if not line.strip():
            continue
        if line in ("[Interface]", "[Peer]"):
            sections.append((line, {}))
            continue
        if not sections or line.count(" = ") != 1:
            raise Rejected("invalid_grammar")
        field, value = line.split(" = ")
        allowed = ("PrivateKey", "Address", "ListenPort") if sections[-1][0] == "[Interface]" else ("PublicKey", "AllowedIPs")
        if field not in allowed or field in sections[-1][1] or not value or value != value.strip():
            raise Rejected("invalid_field")
        sections[-1][1][field] = value
    if not sections or sections[0][0] != "[Interface]" or any(s[0] != "[Peer]" for s in sections[1:]):
        raise Rejected("invalid_sections")
    interface = sections[0][1]
    if set(interface) != {"PrivateKey", "Address", "ListenPort"}:
        raise Rejected("invalid_interface")
    network = ipaddress.ip_network(policy["overlay_cidr"], strict=True)
    if network.version != 4 or not 24 <= network.prefixlen <= 29 or policy["interface"] != "wg0" or policy["port"] != 51820:
        raise Rejected("invalid_policy")
    hub = network.network_address + 1
    if interface["Address"] != f"{hub}/{network.prefixlen}" or interface["ListenPort"] != "51820":
        raise Rejected("policy_mismatch")
    key(interface["PrivateKey"])
    peers, identities, addresses = [], set(), set()
    for _, peer in sections[1:]:
        if set(peer) != {"PublicKey", "AllowedIPs"}:
            raise Rejected("invalid_peer")
        public = key(peer["PublicKey"])
        try:
            prefix = ipaddress.ip_network(peer["AllowedIPs"], strict=True)
        except ValueError:
            raise Rejected("invalid_peer_address") from None
        address = prefix.network_address
        if (prefix.version != 4 or prefix.prefixlen != 32 or str(prefix) != peer["AllowedIPs"]
                or address not in network or address in (network.network_address, hub, network.broadcast_address)
                or address in addresses or public in identities):
            raise Rejected("invalid_peer_identity")
        identities.add(public)
        addresses.add(address)
        peers.append((public, str(prefix)))
    peers.sort(key=lambda p: int(ipaddress.ip_network(p[1]).network_address))
    return interface, peers


def render(parsed, native=False):
    interface, peers = parsed
    lines = ["[Interface]", "PrivateKey = " + interface["PrivateKey"]]
    if not native:
        lines.append("Address = " + interface["Address"])
    lines.append("ListenPort = 51820")
    for public, address in peers:
        lines.extend(["", "[Peer]", "PublicKey = " + public, "AllowedIPs = " + address])
    return ("\n".join(lines) + "\n").encode()


def secure(path, directory=False, public=False):
    """Every privileged parent must be root-owned and unwritable by others."""
    parts = os.path.abspath(path).split("/")
    current = "/"
    for index, part in enumerate(parts[1:]):
        current = os.path.join(current, part)
        info = os.lstat(current)
        last = index == len(parts) - 2
        kind = stat.S_ISDIR(info.st_mode) if not last or directory else stat.S_ISREG(info.st_mode)
        if not kind or info.st_uid != 0 or info.st_mode & 0o022 or (last and not directory and info.st_nlink != 1):
            raise Rejected("unsafe_privileged_path")
    if not directory and not public and info.st_mode & 0o077:
        raise Rejected("unsafe_privileged_file")


def read(path):
    secure(path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        data = file.read(65537)
    if len(data) > 65536:
        raise Rejected("file_too_large")
    return data


def atomic(path, data, mode=0o600, quiesce=True, existing_public=None):
    """Do not restore an older membership after replacement, even on fsync failure."""
    parent = os.path.dirname(path)
    secure(parent, True)
    if os.path.lexists(path):
        secure(path, public=mode != 0o600 if existing_public is None else existing_public)
    temporary = None
    replaced = False
    try:
        fd, temporary = tempfile.mkstemp(prefix=".latchlane-", dir=parent)
        with os.fdopen(fd, "wb") as file:
            file.write(data)
            file.flush()
            os.fchmod(file.fileno(), mode)
            os.fsync(file.fileno())
        os.replace(temporary, path)
        replaced = True
        directory = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except OSError:
        if replaced and path == CONFIG and quiesce:
            try:
                run(["/usr/bin/systemctl", "stop", UNIT], check=False)
            except (Rejected, OSError, subprocess.SubprocessError):
                pass
        error = Rejected("replaced_durability_uncertain" if replaced else "rejected_before_replace")
        error.published = replaced
        raise error from None
    finally:
        primary_error = sys.exc_info()[0] is not None
        if temporary is not None:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
            except OSError:
                if not primary_error:
                    raise


@contextmanager
def rollout_lock(path=None):
    path = SCRATCH + "/admin.lock" if path is None else path
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, "wb") as lock:
        secure(path)
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def present():
    return os.path.exists("/sys/class/net/wg0")


def policy_matches(value, policy):
    try:
        if not isinstance(value, dict) or not isinstance(value.get("nftables"), list):
            return False
        for item in value["nftables"]:
            if not isinstance(item, dict) or len(item) != 1:
                return False
            kind, raw = next(iter(item.items()))
            if not isinstance(raw, dict):
                return False
            if kind == "rule" and (not isinstance(raw.get("expr"), list)
                    or any(not isinstance(expr, dict) or len(expr) != 1 for expr in raw["expr"])):
                return False
        return _policy_matches(value, policy)
    except (ValueError, KeyError, TypeError, AttributeError):
        return False


def _policy_matches(value, policy):
    """Exact reviewed inet policy; retain rule order, ignore only nft metadata."""
    network = ipaddress.ip_network(policy["overlay_cidr"], strict=True)
    prefix = {"prefix": {"addr": str(network.network_address), "len": network.prefixlen}}
    def match(left, right):
        return {"match": {"op": "==", "left": left, "right": right}}
    def meta(field, value):
        return match({"meta": {"key": field}}, value)
    def payload(protocol, field, value):
        return match({"payload": {"protocol": protocol, "field": field}}, value)
    iif, oif = meta("iifname", "wg0"), meta("oifname", "wg0")
    source = payload("ip", "saddr", prefix)
    destination = payload("ip", "daddr", prefix)
    expected = {
        "input": [[iif, payload("tcp", "dport", 22), {"drop": None}],
                  [iif, source, payload("ip", "daddr", str(network.network_address + 1)), {"accept": None}],
                  [iif, {"drop": None}]],
        "forward": [[iif, oif, source, destination, {"accept": None}], [iif, {"drop": None}], [oif, {"drop": None}]],
    }
    chains, rules, tables = {}, {"input": [], "forward": []}, 0
    for item in value["nftables"]:
        if "metainfo" in item:
            continue
        if len(item) != 1:
            return False
        kind, raw = next(iter(item.items()))
        if raw.get("family") != "inet" or raw.get("table", raw.get("name")) != "latchlane":
            continue
        raw = {k: v for k, v in raw.items() if k not in ("handle", "index")}
        if kind == "table":
            tables += 1
            if raw != {"family": "inet", "name": "latchlane"}:
                return False
        elif kind == "chain":
            name = raw.get("name")
            if name not in expected or name in chains or raw != {"family": "inet", "table": "latchlane", "name": name, "type": "filter", "hook": name, "prio": 0, "policy": "accept"}:
                return False
            chains[name] = True
        elif kind == "rule":
            name = raw.get("chain")
            if name not in rules or set(raw) != {"family", "table", "chain", "expr"}:
                return False
            # Runtime counter values never change the verdict policy.
            expressions = [expr for expr in raw["expr"] if set(expr) != {"counter"}]
            rules[name].append(expressions)
        else:
            return False
    return tables == 1 and set(chains) == set(expected) and rules == expected


def policy_source_matches():
    return read("/etc/latchlane/latchlane.nft") == read("/usr/local/lib/latchlane/policy-reference.nft")


def load_claimed_policy():
    """Protected policy, matching receipt and reviewed source; no live table needed."""
    policy = json.loads(read(POLICY))
    if (not isinstance(policy, dict) or set(policy) != {"interface", "overlay_cidr", "port"}
            or policy["interface"] != "wg0" or type(policy["port"]) is not int or policy["port"] != 51820
            or not isinstance(policy["overlay_cidr"], str)):
        raise Rejected("invalid_policy_claim")
    network = ipaddress.ip_network(policy["overlay_cidr"], strict=True)
    if network.version != 4 or not 24 <= network.prefixlen <= 29 or not str(network).startswith("10."):
        raise Rejected("invalid_policy_claim")
    if json.loads(read("/etc/latchlane/table-owner.json")) != policy or not policy_source_matches():
        raise Rejected("invalid_policy_claim")
    return policy


def table_present():
    # Expected decoding/schema failures mean isolation is unverified. Keep this
    # normalization here so sync takes its normal owned-tunnel quiescence path.
    try:
        policy = load_claimed_policy()
        result = run(["/usr/sbin/nft", "-j", "list", "table", "inet", "latchlane"], check=False)
        if result.returncode:
            return False
        value = json.loads(result.stdout)
        return policy_matches(value, policy)
    except (Rejected, OSError, ValueError, KeyError, TypeError):
        return False


def public_key(parsed):
    value = run(["/usr/bin/wg", "pubkey"], (parsed[0]["PrivateKey"] + "\n").encode()).stdout.decode().strip()
    return key(value)


def validate_kernel(parsed):
    """Only regenerated native grammar ever reaches wg; isolate validation."""
    if public_key(parsed) in {p[0] for p in parsed[1]}:
        raise Rejected("duplicate_hub_identity")
    namespace = "llv" + secrets.token_hex(5)
    created = False
    with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
        path = os.path.join(directory, "candidate.conf")
        with open(path, "xb") as file:
            os.chmod(path, 0o600)
            file.write(render(parsed, native=True))
        try:
            run(["/usr/sbin/ip", "netns", "add", namespace])
            created = True
            run(["/usr/sbin/ip", "-n", namespace, "link", "add", "wgcheck", "type", "wireguard"])
            run(["/usr/sbin/ip", "netns", "exec", namespace, "/usr/bin/wg", "setconf", "wgcheck", path])
        finally:
            if created:
                run(["/usr/sbin/ip", "netns", "delete", namespace])


def membership(peers):
    return hashlib.sha256(json.dumps(sorted(peers), separators=(",", ":")).encode()).hexdigest()


def live_peers():
    raw = run(["/usr/bin/wg", "show", "wg0", "allowed-ips"]).stdout.decode("ascii")
    pairs = []
    for line in raw.splitlines():
        fields = line.split()
        if len(fields) != 2:
            raise Rejected("live_membership_unknown")
        pairs.append((key(fields[0]), fields[1]))
    return pairs


def live_identity():
    links = json.loads(run(["/usr/sbin/ip", "-d", "-j", "link", "show", "dev", "wg0"]).stdout)
    if (len(links) != 1 or links[0].get("ifname") != "wg0"
            or links[0].get("linkinfo", {}).get("info_kind") != "wireguard"
            or type(links[0].get("ifindex")) is not int or links[0]["ifindex"] <= 0
            or run(["/usr/bin/wg", "show", "wg0", "listen-port"]).stdout.strip() != b"51820"):
        raise Rejected("unknown_live_interface")
    return {"interface": "wg0", "ifindex": links[0]["ifindex"],
            "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "kind": "wireguard", "port": 51820}


def require_live_owner():
    if present():
        marker = SCRATCH + "/activation-owned.json"
        if not os.path.lexists(marker) or json.loads(read(marker)) != live_identity():
            raise Rejected("live_interface_owner_recovery_required")


def claim_activation():
    # Fixed PostUp hook in the root-only temporary activation profile. wg-quick
    # cleans its own failed up before PostUp; afterwards ExecStopPost uses this proof.
    atomic(SCRATCH + "/activation-owned.json", json.dumps(live_identity(), sort_keys=True).encode(), quiesce=False)


def stop_owned():
    require_live_owner()
    cleanup_activation()


def sync(parsed):
    require_live_owner()
    try:
        if not table_present():
            raise Rejected("policy_missing")
        if not present():
            return "durable"
        with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
            path = os.path.join(directory, "native.conf")
            with open(path, "xb") as file:
                os.chmod(path, 0o600)
                file.write(render(parsed, native=True))
            run(["/usr/bin/wg", "syncconf", "wg0", path])
        if membership(live_peers()) != membership(parsed[1]):
            raise Rejected("membership_mismatch")
        return "applied"
    except (Rejected, OSError, subprocess.SubprocessError):
        run(["/usr/bin/systemctl", "stop", UNIT], check=False)
        raise Rejected("rollout_pending") from None


def quiesce_revocation(parsed):
    require_live_owner()
    # Close the crash window between rename and sync: a removed peer must not
    # remain live if this process is killed after durable replacement.
    if not present():
        return
    try:
        removed = set(live_peers()) - set(parsed[1])
    except (Rejected, OSError, ValueError, subprocess.SubprocessError):
        run(["/usr/bin/systemctl", "stop", UNIT], check=False)
        raise Rejected("rollout_pending") from None
    if removed:
        run(["/usr/bin/systemctl", "stop", UNIT])
        if present():
            raise Rejected("rollout_pending")


def revision(parsed):
    return hashlib.sha256(render(parsed)).hexdigest()


def save_rollout(value, intended):
    atomic(ROLLOUT, json.dumps({"rollout": value, "intended_sha256": intended}, sort_keys=True).encode() + b"\n")


def failure_rollout(error, intended):
    # The durable replacing record already holds intent. Never mask the primary error.
    try:
        save_rollout(str(error), intended)
    except (Rejected, OSError, subprocess.SubprocessError):
        pass


def confirmed_revision(parsed, quiesce=True):
    record = json.loads(read(ROLLOUT)) if os.path.exists(ROLLOUT) else None
    if record is None or record.get("intended_sha256") != revision(parsed):
        if quiesce:
            require_live_owner()
            run(["/usr/bin/systemctl", "stop", UNIT], check=False)
        raise Rejected("intended_revision_unconfirmed")


def pending_durability(desired, force=False):
    confirmed_revision(desired, quiesce=False)
    record = json.loads(read(ROLLOUT))
    if force or record.get("rollout") in ("replacing", "replaced_durability_uncertain"):
        save_rollout("replacing", revision(desired))
        atomic(CONFIG, render(desired), quiesce=False)
        save_rollout("rollout_pending", revision(desired))


def forwarding_ready():
    try:
        if (Path("/proc/sys/net/ipv4/ip_forward").read_text() != "1\n"
                or Path("/proc/sys/net/ipv4/conf/default/forwarding").read_text() != "1\n"):
            raise Rejected("live_forwarding_not_ready")
        value = Path("/proc/sys/net/ipv4/conf/wg0/forwarding")
        if os.path.exists("/sys/class/net/wg0") and value.read_text() != "1\n":
            raise Rejected("live_forwarding_not_ready")
    except OSError as error:
        raise Rejected("live_forwarding_unknown") from error


def activation_guard(policy, confirm=False):
    desired = parse(read(CONFIG), policy)
    confirmed_revision(desired, quiesce=False)
    forwarding_ready()
    if not table_present():
        raise Rejected("policy_missing")
    pending_durability(desired, force=not confirm)
    if confirm:
        require_live_owner()
        if not present() or membership(live_peers()) != membership(desired[1]):
            raise Rejected("membership_mismatch")
        save_rollout("applied", revision(desired))


def activate(policy):
    # This fixed systemd ExecStart owns the lock through wg-quick up and live
    # verification. No config publisher can race between the guard and activation.
    with rollout_lock():
        try:
            activation_guard(policy)
            desired = parse(read(CONFIG), policy)
            validate_kernel(desired)
            if present():
                raise Rejected("interface_already_present")
            with tempfile.TemporaryDirectory(dir=SCRATCH) as directory:
                activation = os.path.join(directory, "wg0.conf")
                with open(activation, "xb") as file:
                    os.chmod(activation, 0o600)
                    # Hooks only in this internally constructed profile; public
                    # input grammar still rejects every caller-supplied hook.
                    raw = render(desired)
                    hook = b"PostUp = /usr/bin/python3 -I /usr/local/lib/latchlane/latchlane-admin.py --claim\n"
                    position = raw.find(b"[Peer]")
                    position = len(raw) if position < 0 else position
                    file.write(raw[:position] + hook + raw[position:])
                run(["/usr/bin/wg-quick", "up", activation])
            activation_guard(policy, confirm=True)
        except (Rejected, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            try:
                cleanup_activation()
            except (Rejected, OSError, subprocess.SubprocessError):
                pass
            raise


def cleanup_activation():
    # ExecStopPost also runs after signal/failed startup. Systemd serializes
    # this unit; do not take the publisher lock: its holder may be waiting on
    # systemctl stop. Cleanup touches only this start receipt and owned link.
    marker = SCRATCH + "/activation-owned.json"
    if not os.path.lexists(marker):
        return
    require_live_owner()
    if present():
        run(["/usr/sbin/ip", "link", "delete", "wg0"])
    if present():
        raise Rejected("interface_survived_cleanup")
    os.unlink(marker)


def status(policy):
    desired = parse(read(CONFIG), policy) if os.path.exists(CONFIG) else None
    exists = present()
    owned = False
    if exists:
        try:
            require_live_owner()
            owned = True
        except (Rejected, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            pass
    forwarding = False
    try:
        forwarding_ready()
        forwarding = True
    except (Rejected, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        pass
    wanted = membership(desired[1]) if desired else None
    live = membership(live_peers()) if exists else None
    active = run(["/usr/bin/systemctl", "is-active", UNIT], check=False).stdout.decode().strip()
    enabled = run(["/usr/bin/systemctl", "is-enabled", UNIT], check=False).stdout.decode().strip()
    record = json.loads(read(ROLLOUT)) if os.path.exists(ROLLOUT) else {}
    recorded = record.get("rollout", "unconfigured")
    table = table_present()
    if desired and record.get("intended_sha256") != revision(desired):
        rollout = "intended_revision_unconfirmed"
    elif recorded in ("replacing", "replaced_durability_uncertain", "rollout_pending"):
        rollout = "replaced_durability_uncertain" if recorded == "replacing" else recorded
    elif exists and owned and wanted == live and table and forwarding:
        rollout = "applied"
    elif exists or active == "active":
        rollout = "rollout_pending"
    else:
        rollout = "durable" if desired else "unconfigured"
    return {"active": active == "active", "enabled": enabled == "enabled", "interface_present": exists,
            "table_present": table, "desired_membership": wanted, "live_membership": live,
            "rollout": rollout}


def execute(verb, policy, candidate_raw=None):
    """Caller holds rollout_lock except start/restart, which own phased locks.

    Their systemctl wait must remain outside the lock used by activation.
    """
    if verb in ("install", "sync", "start", "restart", "stop", "disable"):
        require_live_owner()
    if verb in ("start", "restart"):
        try:
            with rollout_lock():
                desired = parse(read(CONFIG), policy)
                confirmed_revision(desired, quiesce=False)
                if not table_present():
                    raise Rejected("policy_missing")
                pending_durability(desired)
            # The service's activation entry owns the same lock; never wait on
            # systemd while holding it here.
            run(["/usr/bin/systemctl", verb, UNIT])
            with rollout_lock():
                desired = parse(read(CONFIG), policy)
                pending_durability(desired)
                if not table_present() or not present() or membership(live_peers()) != membership(desired[1]):
                    failure_rollout(Rejected("rollout_pending"), revision(desired))
                    raise Rejected("rollout_pending")
                try:
                    forwarding_ready()
                except Rejected:
                    failure_rollout(Rejected("rollout_pending"), revision(desired))
                    raise Rejected("rollout_pending") from None
                save_rollout("applied", revision(desired))
            return {"rollout": "applied"}
        except (Rejected, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            try:
                run(["/usr/bin/systemctl", "stop", UNIT], check=False)
            except (Rejected, OSError, subprocess.SubprocessError):
                pass
            raise
    if verb in ("install", "sync"):
        if verb == "install" and candidate_raw is None:
            raise Rejected("candidate_required")
        candidate = parse(candidate_raw, policy) if verb == "install" else parse(read(CONFIG), policy)
        validate_kernel(candidate)
        if verb == "install" and os.path.lexists(CONFIG):
            previous = parse(read(CONFIG), policy)
            if previous[0]["PrivateKey"] != candidate[0]["PrivateKey"]:
                raise Rejected("owner_rotation_required")
        if verb != "install":
            confirmed_revision(candidate)
        intended = revision(candidate)
        prior_record = read(ROLLOUT) if os.path.exists(ROLLOUT) else None
        prior_config = read(CONFIG) if os.path.exists(CONFIG) else None
        nonremoval = prior_config is not None and not (set(parse(prior_config, policy)[1]) - set(candidate[1]))
        save_rollout("replacing", intended)
        try:
            quiesce_revocation(candidate)
            atomic(CONFIG, render(candidate))
            result = sync(candidate)
            save_rollout(result, intended)
        except (Rejected, OSError, subprocess.SubprocessError) as error:
            restored = False
            if (str(error) == "rejected_before_replace" and nonremoval and prior_record is not None
                    and read(CONFIG) == prior_config):
                record = json.loads(prior_record)
                if record.get("rollout") in ("durable", "applied") and record.get("intended_sha256") == revision(parse(prior_config, policy)):
                    try:
                        atomic(ROLLOUT, prior_record)
                        restored = True
                    except (Rejected, OSError, subprocess.SubprocessError):
                        pass
            if not restored:
                failure_rollout(error, intended)
            raise
        return {"rollout": result}
    if verb == "status":
        return status(policy)
    if verb == "show":
        if not present():
            return {"interface_present": False}
        if not table_present():
            raise Rejected("policy_missing")
        handshakes = run(["/usr/bin/wg", "show", "wg0", "latest-handshakes"]).stdout.decode().splitlines()
        times = [int(line.split()[1]) for line in handshakes]
        transfers = run(["/usr/bin/wg", "show", "wg0", "transfer"]).stdout.decode().splitlines()
        return {"peer_count": len(times), "fresh_handshakes": sum(0 < time.time() - t <= 120 for t in times),
                "received_bytes": sum(int(line.split()[1]) for line in transfers),
                "sent_bytes": sum(int(line.split()[2]) for line in transfers),
                "listen_port_ok": run(["/usr/bin/wg", "show", "wg0", "listen-port"]).stdout.strip() == b"51820"}
    if verb == "nft":
        # The dedicated policy contains no configuration keys or endpoints.
        return {"table": run(["/usr/sbin/nft", "list", "table", "inet", "latchlane"]).stdout.decode()}
    run(["/usr/bin/systemctl", verb, UNIT])
    return {"operation": verb, "ok": True}


def main():
    os.umask(0o077)
    os.environ.clear()
    os.environ.update(ENV)
    try:
        if os.geteuid() != 0 or len(sys.argv) != 2 or sys.argv[1] not in (*VERBS, "--activate", "--cleanup", "--claim", "--stop"):
            raise Rejected("invalid_operation")
        for path in (SCRATCH, "/etc/wireguard", "/etc/latchlane", "/usr/local/lib/latchlane"):
            secure(path, True)
        secure(__file__)
        if sys.argv[1] == "--claim":
            claim_activation()
            return 0
        if sys.argv[1] == "--stop":
            stop_owned()
            return 0
        if sys.argv[1] == "--cleanup":
            cleanup_activation()
            return 0
        candidate_raw = sys.stdin.buffer.read(65537) if sys.argv[1] == "install" else None
        if candidate_raw is not None and len(candidate_raw) > 65536:
            raise Rejected("config_too_large")
        if sys.argv[1] == "--activate":
            activate(json.loads(read(POLICY)))
            return 0
        if sys.argv[1] in ("start", "restart"):
            result = execute(sys.argv[1], json.loads(read(POLICY)))
        else:
            with rollout_lock():
                result = execute(sys.argv[1], json.loads(read(POLICY)), candidate_raw)
        print(json.dumps(result, sort_keys=True))
    except Rejected as error:
        print(json.dumps({"error": str(error)}))
        return 1
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        print('{"error":"operation_failed"}')
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
