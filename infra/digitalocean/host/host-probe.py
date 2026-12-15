"""Fixed read-only owner probe. Never load modules or instantiate legacy tables."""
import fnmatch
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import platform
import pwd
import re
import shutil
import shlex
import stat
import subprocess
import sys
import urllib.request

ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C"}


def target_fingerprint(droplet_id, machine_hash):
    return hashlib.sha256((droplet_id + ":" + machine_hash).encode()).hexdigest()


def policy_fingerprint(overlay, public_key):
    return hashlib.sha256(json.dumps({"overlay_cidr": overlay, "ssh_public_key": public_key}, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def source_fingerprint(directory):
    return hashlib.sha256(b"".join(p.name.encode() + b"\0" + p.read_bytes() + b"\0" for p in sorted(Path(directory).iterdir()) if p.is_file() and p.suffix != ".pyc")).hexdigest()


WG_PROPERTIES = "FragmentPath,DropInPaths,Type,RemainAfterExit,Environment,EnvironmentFiles,ExecStart,ExecStop,ExecReload,ExecStartPre,ExecStartPost,ExecStopPost,Requires,BindsTo,After,NeedDaemonReload"


def wg_definition_safe(definition, owned=False):
    fields = dict(line.split("=", 1) for line in definition.get("stdout", "").splitlines() if "=" in line)
    if (definition.get("ok") is not True
            or fields.get("FragmentPath") not in ("/lib/systemd/system/wg-quick@.service", "/usr/lib/systemd/system/wg-quick@.service")
            or fields.get("DropInPaths", "unknown").split() != ([WG_DROPIN] if owned else [])
            or fields.get("NeedDaemonReload") != "no"
            or fields.get("Type") != "oneshot" or fields.get("RemainAfterExit") != "yes"
            or fields.get("Environment") not in ("", "WG_ENDPOINT_RESOLUTION_RETRIES=infinity")
            or any(fields.get(k) != "" for k in ("EnvironmentFiles", "ExecStartPre", "ExecStartPost"))):
        return False
    if owned:
        if (definition.get("dropin_sha256") != reviewed_asset_hash(WG_DROPIN)
                or fields.get("ExecReload") != ""
                or any("latchlane-nft.service" not in fields.get(k, "").split() for k in ("Requires", "BindsTo", "After"))):
            return False
        commands = {k: "/usr/bin/python3 -I /usr/local/lib/latchlane/latchlane-admin.py " + verb
                    for k, verb in (("ExecStart", "--activate"), ("ExecStop", "--stop"), ("ExecStopPost", "--cleanup"))}
    else:
        if fields.get("ExecStopPost") != "":
            return False
        commands = {"ExecStart": "/usr/bin/wg-quick up wg0", "ExecStop": "/usr/bin/wg-quick down wg0"}
    for key, argv in commands.items():
        prefix = "{ path=" + argv.split()[0] + " ; argv[]=" + argv + " ;"
        raw = fields.get(key, "")
        if (len(raw) > 4096 or not raw.startswith(prefix) or raw.count("{") != 1
                or raw.count("}") != 1 or "ignore_errors=no" not in raw):
            return False
    return True


def sole_sudo_denial(stdout, stderr=""):
    allowed = {"User latchlane-admin is not allowed to run sudo on " + name + "."
               for name in (platform.node(), platform.node().split(".")[0])}
    return (not stdout.strip() and stderr.strip() in allowed or
            not stderr.strip() and stdout.strip() in allowed)


def admin_grants(admin):
    result = admin.get("sudo", {})
    if result.get("no_grants") is True:
        # command() verified the sole denial against the remote producer's host.
        # Consume that normalized fact without consulting workstation identity.
        if result.get("returncode", 1) not in (0, 1) or result.get("stdout", "").strip():
            return None
        return set()
    return sudo_grants(result.get("stdout", ""), admin.get("known_foundation_grant", False))


def command(argv):
    try:
        result = subprocess.run(argv, capture_output=True, env=ENV, timeout=20, check=False)
        stdout = result.stdout.decode("utf-8", "replace")
        stderr = result.stderr.decode("utf-8", "replace")
        denial = (argv == ["/usr/bin/sudo", "-n", "-l", "-U", "latchlane-admin"]
                  and result.returncode in (0, 1) and sole_sudo_denial(stdout, stderr))
        return {"ok": result.returncode == 0, "returncode": result.returncode,
                "stdout": "" if denial else stdout, "no_grants": denial}
    except (OSError, subprocess.SubprocessError):
        return {"ok": False, "stdout": ""}


def contents(path):
    try:
        return Path(path).read_text()
    except OSError:
        return None


def protected_read(path, *, private=False, mode=None):
    """Bounded public facts only; prove ancestors and the opened file itself."""
    target = Path(path)
    for parent in target.parents:
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("unsafe_protected_parent")
    before = target.lstat()
    fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(file.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                or info.st_mode & (0o077 if private else 0o022)
                or mode is not None and stat.S_IMODE(info.st_mode) != mode
                or (before.st_dev, before.st_ino) != (info.st_dev, info.st_ino)):
            raise ValueError("unsafe_protected_file")
        raw = file.read(256 * 1024 + 1)
        after = os.fstat(file.fileno())
    if len(raw) > 256 * 1024 or (info.st_size, info.st_mtime_ns, info.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
        raise ValueError("protected_file_changed")
    return raw, stat.S_IMODE(info.st_mode)


def protected_fact(path):
    """Capture root ownership and contents remotely, including every parent."""
    try:
        raw, mode = protected_read(path, private=True)
        return {"data": json.loads(raw), "uid": 0, "mode": mode}
    except (OSError, ValueError):
        return None


def admin_key_access():
    try:
        path = Path("/etc/latchlane-ssh/authorized_keys")
        for parent in path.parents:
            info = parent.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or not info.st_mode & 0o001:
                return False
        info = path.lstat()
        return stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1 and not info.st_mode & 0o022 and bool(info.st_mode & 0o004)
    except OSError:
        return False


def service(unit):
    return command(["/usr/bin/systemctl", "show", unit, "--property=LoadState,ActiveState,UnitFileState"])


def service_state(result):
    fields = dict(line.split("=", 1) for line in result["stdout"].splitlines() if "=" in line)
    load, active, enabled = (fields.get(k) for k in ("LoadState", "ActiveState", "UnitFileState"))
    if load == "not-found" and active == "inactive" and enabled in ("", "disabled", "masked") and (result.get("ok") or result.get("returncode") == 1):
        return "absent"
    if not result.get("ok"):
        return "unknown"
    if load not in ("loaded", "masked") or active not in ("active", "inactive") or enabled not in ("enabled", "enabled-runtime", "disabled", "static", "indirect", "masked", "masked-runtime", "generated", "transient", "alias"):
        return "unknown"
    return active


def loader_off(result):
    return service_state(result) in ("inactive", "absent") and not any(line in ("UnitFileState=enabled", "UnitFileState=enabled-runtime", "UnitFileState=masked-runtime") for line in result["stdout"].splitlines())


def ufw_recipe():
    config = None
    try:
        config = protected_read("/etc/ufw/ufw.conf")[0].decode()
    except (OSError, ValueError):
        pass
    return {
        "definition": command(["/usr/bin/systemctl", "show", "ufw.service", "--property=FragmentPath,DropInPaths,Type,RemainAfterExit,Environment,EnvironmentFiles,ExecStart,NeedDaemonReload"]),
        "version": command(["/usr/bin/dpkg-query", "-W", "-f=${Version}", "ufw"]),
        "verify": command(["/usr/bin/dpkg", "--verify", "ufw"]),
        "config": config}


def ufw_inert(host):
    """Only the packaged Debian/Ubuntu disabled start-quiet oneshot recipe.

    Package verification covers its executable/unit, not just a trusted flag.
    Never invoke ufw or instantiate tables to obtain this evidence.
    """
    try:
        facts = host["ufw_recipe"]
        if not all(facts[name]["ok"] for name in ("definition", "version", "verify")):
            return False
        fields = dict(line.split("=", 1) for line in facts["definition"]["stdout"].splitlines() if "=" in line)
        if (service_state(host["ufw"]) not in ("active", "inactive") or fields.get("Type") != "oneshot"
                or fields.get("RemainAfterExit") != "yes" or fields.get("DropInPaths") != ""
                or fields.get("NeedDaemonReload") != "no"
                or fields.get("Environment") != "" or fields.get("EnvironmentFiles", "") != ""
                or fields.get("FragmentPath") not in ("/lib/systemd/system/ufw.service", "/usr/lib/systemd/system/ufw.service")
                or not re.fullmatch(r"\{ path=/lib/ufw/ufw-init ; argv\[\]=/lib/ufw/ufw-init start quiet ; ignore_errors=no ; [^{}]+\}", fields.get("ExecStart", ""))
                or not re.fullmatch(r"0\.36\.2-[0-9]+(?:ubuntu[0-9.]+)?\n?", facts["version"]["stdout"])):
            return False
        # The sole allowed checksum difference is the non-executable config we
        # parse below; all packaged scripts and the unit must verify unchanged.
        if any(not re.fullmatch(r"\?\?5\?\?\?\?\?\?\s+c /etc/ufw/ufw\.conf", line)
               for line in facts["verify"]["stdout"].splitlines()):
            return False
        config = [line.strip() for line in facts["config"].splitlines()
                  if line.strip() and not line.lstrip().startswith("#")]
        if config.count("ENABLED=no") != 1 or any(line not in ("ENABLED=no", "LOGLEVEL=low", "LOGLEVEL=medium", "LOGLEVEL=high", "LOGLEVEL=full", "LOGLEVEL=off") for line in config):
            return False
        nft = json.loads(host["nft"]["stdout"])["nftables"]
        if not host["nft"]["ok"] or not isinstance(nft, list):
            return False
        for item in nft:
            if not isinstance(item, dict):
                return False
            for raw in item.values():
                if not isinstance(raw, dict):
                    return False
                if any(str(raw.get(key, "")).lower().startswith("ufw") for key in ("name", "table", "chain")):
                    return False
        return all(value["ok"] and "ufw" not in value["stdout"].lower() for value in host["legacy"].values())
    except (KeyError, ValueError, TypeError, AttributeError):
        return False


def docker_backend(raw):
    value = json.loads(raw)
    if not isinstance(value, dict) or value.get("Driver") not in ("iptables", "nftables"):
        raise ValueError("unknown_docker_backend")
    return value["Driver"]


def listener_inventory():
    # proc socket inventories never request sock_diag module loading.
    try:
        lines = []
        for family in ("udp", "udp6", "tcp", "tcp6"):
            raw = contents("/proc/net/" + family)
            if raw is None:
                raise ValueError("unknown_listener_inventory")
            for row in raw.splitlines()[1:]:
                fields = row.split()
                port = int(fields[1].split(":")[1], 16)
                lines.append(f"{family} {fields[1]} port={port} state={fields[3]}")
        return {"ok": True, "stdout": "\n".join(lines)}
    except (ValueError, IndexError):
        return {"ok": False, "stdout": ""}


def module_ready(name):
    if Path("/sys/module/" + name).is_dir():
        return True
    info = command(["/usr/sbin/modinfo", "-F", "filename", name])
    return info["ok"] and info["stdout"].strip() == "(builtin)"


METADATA_ENDPOINT = "http://" + str(ipaddress.IPv4Address(0xa9fea9fe)) + "/metadata/v1/id"


class NoMetadataRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        fp.close()
        raise ValueError("metadata_redirect")


def identity():
    # No token, proxy, redirect, or user-controlled URL reaches the host metadata service.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoMetadataRedirect())
    with opener.open(METADATA_ENDPOINT, timeout=3) as response:
        if response.geturl() != METADATA_ENDPOINT:
            raise ValueError("invalid_metadata_origin")
        length = response.headers.get("Content-Length")
        if length is not None and (not re.fullmatch(r"[0-9]+", length) or not 1 <= int(length) <= 10):
            raise ValueError("invalid_metadata_length")
        try:
            raw = response.read(11)
            if response.read(1) or length is not None and len(raw) != int(length):
                raise ValueError("incomplete_metadata_identity")
        except http.client.HTTPException as error:
            raise ValueError("incomplete_metadata_identity") from error
        value = raw.decode("ascii")
    if not re.fullmatch(r"[1-9][0-9]{0,9}", value) or int(value) > 2147483647:
        raise ValueError("invalid_metadata_identity")
    return value


def connection_context(user, connection):
    remote, remote_port, local, local_port = connection.split()
    ipaddress.ip_address(remote)
    ipaddress.ip_address(local)
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*", user) or not all(port.isdecimal() and 1 <= int(port) <= 65535 for port in (remote_port, local_port)):
        raise ValueError("invalid_connection_context")
    return {"user": user, "host": remote, "addr": remote, "laddr": local, "lport": local_port}


def forwarding_sources():
    selected = {}
    for directory in ("/usr/lib/sysctl.d", "/usr/local/lib/sysctl.d", "/run/sysctl.d", "/etc/sysctl.d"):
        for path in Path(directory).glob("*.conf"):
            selected[path.name] = path
    result = {str(selected[name]): contents(selected[name]) for name in sorted(selected)}
    # procps sysctl --system also reads this last.
    if Path("/etc/sysctl.conf").exists():
        result["/etc/sysctl.conf"] = contents("/etc/sysctl.conf")
    return result


def latchlane_sysctl_only(raw):
    # This reserved file is replaced as a whole, never used as a general editor.
    return isinstance(raw, str) and raw.strip() == "net.ipv4.ip_forward = 1"


def stock_rules(result):
    if not isinstance(result, dict) or result.get("ok") is not True:
        return False
    try:
        rules = json.loads(result["stdout"])
    except (ValueError, KeyError, TypeError):
        return False
    expected = [{"priority": priority, "src": "all", "table": table}
                for priority, table in ((0, "local"), (32766, "main"), (32767, "default"))]
    return type(rules) is list and rules == expected and all(type(rule.get("priority")) is int for rule in rules)


def forwarding_safe(sources):
    if not isinstance(sources, dict) or any(raw is None for raw in sources.values()):
        return False
    for name, raw in sources.items():
        if name == "/etc/sysctl.d/90-latchlane.conf" and not latchlane_sysctl_only(raw):
            return False
        for line in raw.splitlines():
            line = re.split(r"[#;]", line, maxsplit=1)[0].strip()
            key = line.split("=", 1)[0].strip().lstrip("-").replace("/", ".")
            relevant = any(fnmatch.fnmatchcase(candidate, key) for candidate in ("net.ipv4.ip_forward", "net.ipv4.conf.all.forwarding", "net.ipv4.conf.default.forwarding", "net.ipv4.conf.wg0.forwarding"))
            if relevant and key not in ("net.ipv4.ip_forward", "net.ipv4.conf.all.forwarding") and ("=" not in line or line.split("=", 1)[1].strip() != "1"):
                return False
            if key.startswith("net.ipv4.conf.") and key.endswith(".forwarding"):
                interface = key[len("net.ipv4.conf."):-len(".forwarding")]
                relevant = any(fnmatch.fnmatchcase(name, interface) for name in ("all", "default", "wg0"))
                if not interface or any(c in interface for c in "[]?\\"):
                    return False
                # Per-interface/default settings are not repaired by ip_forward.
                if relevant and interface != "all" and ("=" not in line or line.split("=", 1)[1].strip() != "1"):
                    return False
            if relevant:
                if "=" not in line:
                    return False
                value = line.split("=", 1)[1].strip()
                if value not in ("0", "1") or value == "0" and (Path(name).name > "90-latchlane.conf" or name == "/etc/sysctl.conf"):
                    return False
    return True


def legacy_table_facts():
    values, status = {}, {}
    for family, module, path in (("tables", "ip_tables", "/proc/net/ip_tables_names"),
                                 ("tables6", "ip6_tables", "/proc/net/ip6_tables_names")):
        values[family], status[family] = None, "failed"
        try:
            with open(path, "rb") as file:
                raw = file.read(65537)
            if len(raw) <= 65536 and (not raw or raw.endswith(b"\n")):
                values[family], status[family] = raw.decode("ascii"), "read"
        except FileNotFoundError:
            try:
                os.stat("/sys/module/" + module)
            except FileNotFoundError:
                status[family] = "absent"
            except OSError:
                pass
        except (OSError, UnicodeError):
            pass
    return {**values, "legacy_status": status}


def legacy_inventory(host):
    """Require complete, unchanged inventories and well delimited unfiltered saves."""
    if set(host["legacy"]) - {"tables", "tables6"}:
        return False
    for family in ("tables", "tables6"):
        module = "ip_tables" if family == "tables" else "ip6_tables"
        for boundary in ("before", "after"):
            facts = host[boundary]
            status = facts.get("legacy_status", {}).get(family)
            if facts[family] is None:
                modules = facts.get("modules")
                if (status != "absent" or modules is None
                        or module in {line.split()[0] for line in modules.splitlines()}):
                    return False
            elif status != "read" or not isinstance(facts[family], str):
                return False
        if host["before"]["legacy_status"][family] != host["after"]["legacy_status"][family]:
            return False
        before = (host["before"][family] or "").splitlines()
        after = (host["after"][family] or "").splitlines()
        if (before != after or len(set(before)) != len(before)
                or any(t not in ("filter", "nat", "mangle", "raw", "security") for t in before)):
            return False
        result = host["legacy"].get(family)
        if not before:
            if result is not None:
                return False
            continue
        if not result or not result.get("ok"):
            return False
        tables, current = [], None
        for line in result["stdout"].splitlines():
            if not line or line.startswith("#"):
                continue
            if line.startswith("*"):
                if current is not None:
                    return False
                current = line[1:]
                tables.append(current)
            elif line == "COMMIT":
                if current is None:
                    return False
                current = None
            elif current is None or not line.startswith((":", "-A ")):
                return False
        if current is not None or sorted(tables) != sorted(before):
            return False
    return True


def forwarding_facts():
    return {"ip_forward": contents("/proc/sys/net/ipv4/ip_forward"),
            "forwarding_live": {name: contents(f"/proc/sys/net/ipv4/conf/{name}/forwarding") for name in ("default", "wg0")},
            "links": command(["/usr/sbin/ip", "-j", "-d", "link", "show"])}


def forwarding_live_safe(host, ready=False, *, links=None):
    live = host.get("forwarding_live")
    try:
        if links is None:
            links = json.loads(host["links"]["stdout"])
        if not host["links"]["ok"] or not isinstance(links, list):
            return False
        exists = any(link.get("ifname") == "wg0" for link in links)
        if not isinstance(live, dict) or set(live) != {"default", "wg0"}:
            return False
        if live["default"] not in ("0\n", "1\n"):
            return False
        if exists:
            if live["wg0"] not in ("0\n", "1\n"):
                return False
        elif live["wg0"] is not None:
            return False
        if not ready and host["ip_forward"] == "0\n":
            return True  # The approved global enable must recheck its actual result.
        return host["ip_forward"] == "1\n" and live["default"] == "1\n" and (not exists or live["wg0"] == "1\n")
    except (ValueError, KeyError, TypeError):
        return False


def legacy_safe(raw, destinations=None, isolated_bridges=(), family="ip"):
    """Translate the narrow save format into the same required-path proof."""
    if family not in ("ip", "ip6"):
        return False
    items, table = [], None
    try:
        for line in raw.splitlines():
            if not line or line.startswith("#") or line == "COMMIT":
                continue
            if line.startswith("*"):
                table = line[1:]
                continue
            if line.startswith(":"):
                name, policy, *_ = line[1:].split()
                chain = {"family": family, "table": table, "name": name}
                if policy != "-":
                    chain.update(hook=name.lower(), policy=policy.lower())
                items.append({"chain": chain})
                continue
            fields = shlex.split(line)
            if len(fields) < 4 or fields[0] != "-A":
                return False
            expr, i, negate = [], 2, False
            while i < len(fields):
                flag = fields[i]
                if flag == "!":
                    if negate:
                        return False
                    negate = True
                    i += 1
                    continue
                if i + 1 >= len(fields):
                    return False
                value = fields[i+1]
                left = None
                if flag in ("-p", "--protocol"):
                    left = {"meta": {"key": "l4proto"}}
                elif flag in ("-s", "--source", "-d", "--destination"):
                    left = {"payload": {"protocol": "ip", "field": "saddr" if flag in ("-s", "--source") else "daddr"}}
                elif flag in ("-i", "-o"):
                    left = {"meta": {"key": "iifname" if flag == "-i" else "oifname"}}
                elif flag == "--dst-type" and value == "LOCAL":
                    left, value = {"fib": {"result": "type", "flags": ["daddr"]}}, "local"
                elif flag in ("-j", "-g"):
                    target = value.lower()
                    if target in ("accept", "return", "log", "dnat", "snat", "masquerade", "drop", "reject"):
                        expr.append({target: None})
                    else:
                        expr.append({"jump": {"target": value}})
                    # Translation options occur after the action and cannot prove safety.
                elif flag == "--tcp-flags":
                    allowed = {"FIN", "SYN", "RST", "PSH", "ACK", "URG", "ALL", "NONE"}
                    if i + 2 >= len(fields) or any(not token or not set(token.split(",")).issubset(allowed) for token in fields[i+1:i+3]):
                        return False
                    negate = False
                    i += 3
                    continue
                elif flag not in ("-m", "--dport", "--sport", "--to-destination", "--to-source", "--to-ports", "--comment", "--ctstate"):
                    return False
                if left is not None:
                    expr.append({"match": {"left": left, "op": "!=" if negate else "==", "right": value}})
                negate = False
                i += 2
            if negate:
                return False
            items.append({"rule": {"family": family, "table": table, "chain": fields[1], "expr": expr}})
    except (ValueError, IndexError):
        return False
    return foreign_safe(items, False, destinations, isolated_bridges)


def password_locked(account):
    if account.pw_passwd == "!":
        return True
    status = command(["/usr/bin/passwd", "-S", "latchlane-admin"])
    return status["ok"] and status["stdout"].split()[:2] == ["latchlane-admin", "L"]


WG_DROPIN = "/etc/systemd/system/wg-quick@wg0.service.d/10-latchlane.conf"


POLICY_UNIT = "/etc/systemd/system/latchlane-nft.service"


def protected_bytes_hash(path):
    try:
        return hashlib.sha256(protected_read(path)[0]).hexdigest()
    except (OSError, ValueError):
        return None


def reviewed_asset_hash(path):
    """Local assessment only: expected bytes come from the reviewed manifest."""
    directory = Path(__file__).resolve().parent
    assets = json.loads((directory / "assets.json").read_bytes())
    source, = [asset["source"] for asset in assets if asset["path"] == path]
    # These fixed executable/unit paths never contain overlay substitutions.
    if source not in ("wg0-policy.conf", "latchlane-nft.service", "latchlane-policy"):
        raise ValueError("unknown_reviewed_asset")
    return hashlib.sha256((directory / source).read_bytes()).hexdigest()


def pending_wg_safe(facts):
    return (isinstance(facts, dict) and set(facts) == {"safe", "dropin_sha256"}
            and facts["safe"] is True and
            (facts["dropin_sha256"] is None or facts["dropin_sha256"] == reviewed_asset_hash(WG_DROPIN)))


def policy_recipe():
    bases = ("/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system")
    paths = [base + "/latchlane-nft.service" for base in bases if os.path.lexists(base + "/latchlane-nft.service")]
    drops = any(os.path.lexists(base + "/" + name) for base in bases
                for name in ("latchlane-nft.service.d", "latchlane-.service.d", "service.d"))
    return {"paths": paths, "dropins_present": drops,
            "unit_sha256": protected_bytes_hash(POLICY_UNIT),
            "helper_sha256": protected_bytes_hash("/usr/local/sbin/latchlane-policy"),
            "definition": command(["/usr/bin/systemctl", "show", "latchlane-nft.service", "--property=FragmentPath,DropInPaths,Names,Type,RemainAfterExit,Environment,EnvironmentFiles,ExecStart,ExecReload,ExecStop,ExecStartPre,ExecStartPost,ExecStopPost,NeedDaemonReload"])}


def policy_recipe_safe(host, owned=False, pending=False):
    recipe = host.get("policy_recipe", {})
    definition = recipe.get("definition", {})
    fields = dict(line.split("=", 1) for line in definition.get("stdout", "").splitlines() if "=" in line)
    if recipe.get("dropins_present") is not False:
        return False
    if not owned:
        return (recipe.get("paths") == [] and service_state(host["policy_unit"]) == "absent"
                and fields.get("FragmentPath") == "" and fields.get("DropInPaths") == ""
                and (definition.get("ok") or definition.get("returncode") == 1))
    if (pending and recipe.get("paths") == [POLICY_UNIT]
            and recipe.get("unit_sha256") == reviewed_asset_hash(POLICY_UNIT)
            and recipe.get("helper_sha256") == reviewed_asset_hash("/usr/local/sbin/latchlane-policy")
            and service_state(host["policy_unit"]) == "absent"
            and fields.get("FragmentPath") == "" and fields.get("DropInPaths") == ""
            and (definition.get("ok") or definition.get("returncode") == 1)):
        return True
    if (recipe.get("paths") != [POLICY_UNIT] or recipe.get("unit_sha256") != reviewed_asset_hash(POLICY_UNIT)
            or recipe.get("helper_sha256") != reviewed_asset_hash("/usr/local/sbin/latchlane-policy") or not definition.get("ok")
            or fields.get("FragmentPath") != POLICY_UNIT or fields.get("DropInPaths") != ""
            or fields.get("Names") != "latchlane-nft.service" or fields.get("Type") != "oneshot"
            or fields.get("RemainAfterExit") != "yes" or fields.get("NeedDaemonReload") not in (("no", "yes") if pending else ("no",))
            or any(fields.get(k, "") != "" for k in ("Environment", "EnvironmentFiles", "ExecStartPre", "ExecStartPost", "ExecStopPost"))):
        return False
    for name, verb in (("ExecStart", "load"), ("ExecReload", "load"), ("ExecStop", "stop")):
        # systemctl serializes one command with execution-status metadata after argv.
        raw = fields.get(name, "")
        prefix = "{ path=/usr/local/sbin/latchlane-policy ; argv[]=/usr/local/sbin/latchlane-policy " + verb + " ;"
        if not raw.startswith(prefix) or raw.count("{") != 1 or raw.count("}") != 1 or "ignore_errors=no" not in raw:
            return False
    return True


def pending_wg_disk():
    """Exact disk state only; systemd may not yet have reloaded the owned drop-in."""
    directory = Path(WG_DROPIN).parent
    try:
        for pin in ("/etc/latchlane/hub.json", "/etc/latchlane/table-owner.json"):
            if os.path.lexists(pin) and protected_fact(pin) is None:
                return {"safe": False, "dropin_sha256": None}
        if os.path.lexists("/etc/wireguard/wg0.conf") or os.path.lexists("/etc/systemd/system/wg-quick@wg0.service"):
            return {"safe": False, "dropin_sha256": None}
        # A stale daemon cache cannot prove absence of other on-disk overrides.
        for base in ("/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"):
            if os.path.lexists(base + "/wg-quick@wg0.service"):
                return {"safe": False, "dropin_sha256": None}
            if base in ("/etc/systemd/system", "/run/systemd/system", "/usr/local/lib/systemd/system") and os.path.lexists(base + "/wg-quick@.service"):
                return {"safe": False, "dropin_sha256": None}
            for name in ("wg-quick@wg0.service.d", "wg-quick@.service.d", "wg-.service.d", "service.d"):
                candidate = Path(base) / name
                if candidate != directory and os.path.lexists(candidate):
                    return {"safe": False, "dropin_sha256": None}
        for parent in (directory, *directory.parents):
            if parent == directory and not os.path.lexists(parent):
                continue
            info = parent.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                return {"safe": False, "dropin_sha256": None}
        if not directory.exists():
            return {"safe": True, "dropin_sha256": None}
        entries = list(directory.iterdir())
        if not entries:
            return {"safe": True, "dropin_sha256": None}
        if entries != [Path(WG_DROPIN)]:
            return {"safe": False, "dropin_sha256": None}
        raw, _ = protected_read(entries[0], mode=0o644)
        return {"safe": True, "dropin_sha256": hashlib.sha256(raw).hexdigest()}
    except (OSError, ValueError):
        return {"safe": False, "dropin_sha256": None}


def stock_ssh_recipe(fields, defaults, argv=None, serving=False):
    """Ubuntu stock service only. Unknown startup overrides require owner repair."""
    if (fields.get("FragmentPath") not in ("/usr/lib/systemd/system/ssh.service", "/lib/systemd/system/ssh.service")
            or fields.get("DropInPaths") != "" or fields.get("Environment", "") != ""
            or fields.get("EnvironmentFiles") not in ("/etc/default/ssh (ignore_errors=yes)", "-/etc/default/ssh (ignore_errors=yes)")
            or not re.search(r"path=/usr/sbin/sshd ; argv\[\]=/usr/sbin/sshd -D \$SSHD_OPTS ;", fields.get("ExecStart", ""))):
        raise ValueError("unknown_ssh_startup_recipe")
    for line in defaults.splitlines():
        line = line.strip()
        if line and not line.startswith("#") and line not in ('SSHD_OPTS=', 'SSHD_OPTS=""', "SSHD_OPTS=''"):
            raise ValueError("unknown_ssh_startup_options")
    if not any(line.strip() in ('SSHD_OPTS=', 'SSHD_OPTS=""', "SSHD_OPTS=''") for line in defaults.splitlines()):
        raise ValueError("unknown_ssh_startup_options")
    state = fields.get("ActiveState")
    if state == "active":
        # sshd may rewrite its process title; only known stock titles qualify.
        if not serving or not (argv == ["/usr/sbin/sshd", "-D"] or isinstance(argv, list) and len(argv) == 1 and re.fullmatch(r"sshd: /usr/sbin/sshd -D \[listener\] [0-9]+ of [0-9]+-[0-9]+ startups", argv[0])):
            raise ValueError("unknown_serving_sshd")
    elif state != "inactive" or fields.get("MainPID") != "0":
        raise ValueError("unknown_ssh_service_state")


def snapshot():
    before = {"modules": contents("/proc/modules"), **legacy_table_facts()}
    result = {"before": before, "os_release": contents("/etc/os-release"), "architecture": platform.machine(),
              "machine_hash": hashlib.sha256((contents("/etc/machine-id") or "").encode()).hexdigest(),
              **forwarding_facts(),
              "rp_filter": {name: contents(f"/proc/sys/net/ipv4/conf/{name}/rp_filter") for name in ("all", "default")},
              "tools": {name: shutil.which(name) is not None for name in ("python3", "wg", "wg-quick", "nft", "ip", "visudo", "sshd")},
              "wireguard_kernel": Path("/sys/module/wireguard").exists() or command(["/usr/sbin/modinfo", "-F", "filename", "wireguard"])["ok"],
              "sysctl_sources": forwarding_sources(),
              "ssh_connection": os.environ.get("SSH_CONNECTION", ""),
              "hub_policy": protected_fact("/etc/latchlane/hub.json"),
              "activation_owner": protected_fact("/run/latchlane/activation-owned.json"),
              "boot_id": contents("/proc/sys/kernel/random/boot_id"),
              "table_owner": protected_fact("/etc/latchlane/table-owner.json"),
              "admin_key_access": admin_key_access(),
              "install_journal": protected_fact("/var/lib/latchlane/install-journal.json"),
              "nft_prerequisites": all(module_ready(name) for name in ("nf_tables", "nfnetlink"))}
    try:
        result["droplet_id"] = identity()
    except (OSError, ValueError):
        result["droplet_id"] = None
    probes = {
        "addresses": ["/usr/sbin/ip", "-j", "address", "show"],
        "routes": ["/usr/sbin/ip", "-4", "-j", "route", "show", "table", "all"],
        "rules4": ["/usr/sbin/ip", "-4", "-j", "rule", "show"],
        "routes6": ["/usr/sbin/ip", "-j", "-6", "route", "show", "table", "all"],
        "iptables_backend": ["/usr/sbin/iptables", "--version"],
        "sshd": ["/usr/sbin/sshd", "-t"],
    }
    result.update({name: command(argv) for name, argv in probes.items()})
    result["nft"] = command(["/usr/sbin/nft", "-j", "list", "ruleset"]) if result["nft_prerequisites"] else {"ok": False, "stdout": ""}
    result["listeners"] = listener_inventory()
    result["wg_listen"] = {"ok": False, "stdout": ""}
    if Path("/sys/module/wireguard").exists() and result["links"]["ok"]:
        try:
            links = json.loads(result["links"]["stdout"])
            if not isinstance(links, list):
                links = []
        except ValueError:
            links = []
        if any(link.get("ifname") == "wg0" and link.get("linkinfo", {}).get("info_kind") == "wireguard" for link in links):
            result["wg_listen"] = command(["/usr/bin/wg", "show", "wg0", "listen-port"])
    result["wg_pending_disk"] = pending_wg_disk()
    result["policy_recipe"] = policy_recipe()
    for name, unit in {"wg_unit": "wg-quick@wg0.service", "policy_unit": "latchlane-nft.service", "global_nft": "nftables.service", "ufw": "ufw.service", "firewalld": "firewalld.service", "docker_service": "docker.service"}.items():
        result[name] = service(unit)
    if not loader_off(result["ufw"]):
        result["ufw_recipe"] = ufw_recipe()
    # Inventory metadata only: never read a private WireGuard profile.
    result["wg_definition"] = command(["/usr/bin/systemctl", "show", "wg-quick@wg0.service", "--property=" + WG_PROPERTIES])
    result["wg_definition"]["dropin_sha256"] = protected_bytes_hash(WG_DROPIN)
    result["wg_metadata"] = {"profile": os.path.lexists("/etc/wireguard/wg0.conf"),
                             "override": os.path.lexists("/etc/systemd/system/wg-quick@wg0.service") or os.path.lexists("/etc/systemd/system/wg-quick@wg0.service.d")}
    result["legacy"] = {}
    for family, tool in (("tables", "/usr/sbin/iptables-legacy-save"), ("tables6", "/usr/sbin/ip6tables-legacy-save")):
        if (before[family] or "").splitlines():
            # Unfiltered save does not autoload a table that disappeared since proc.
            result["legacy"][family] = command([tool])
    if service_state(result["docker_service"]) == "active":
        result["docker_info"] = command(["/usr/bin/docker", "info", "--format", '{{json .FirewallBackend}}'])
        result["docker_containers"] = command(["/usr/bin/docker", "ps", "--format", '{{json .ID}} {{json .Status}} {{json .Ports}}'])
        result["docker_networks"] = command(["/usr/bin/docker", "network", "ls", "--quiet"])
        result["docker_subnets"] = []
        if result["docker_networks"]["ok"]:
            for network in result["docker_networks"]["stdout"].splitlines():
                if not network or any(c not in "0123456789abcdef" for c in network):
                    raise ValueError("unknown_docker_network")
                result["docker_subnets"].append(command(["/usr/bin/docker", "network", "inspect", "--format", '{{json .IPAM.Config}}', network]))
    try:
        account = pwd.getpwnam("latchlane-admin")
        result["admin"] = {"present": True, "uid": account.pw_uid,
                           "known_foundation_grant": "latchlane-admin ALL=(ALL) NOPASSWD:ALL" in (contents("/etc/sudoers.d/90-cloud-init-users") or "").splitlines(),
                           "password_locked": password_locked(account),
                           "groups": command(["/usr/bin/id", "-nG", "latchlane-admin"]),
                           "sudo": command(["/usr/bin/sudo", "-n", "-l", "-U", "latchlane-admin"])}
    except KeyError:
        result["admin"] = {"present": False}
    result["ssh_startup"] = command(["/usr/bin/systemctl", "show", "ssh.service", "--property=FragmentPath,DropInPaths,Environment,EnvironmentFiles,ExecStart,ActiveState,MainPID"])
    result["ssh_defaults"] = contents("/etc/default/ssh")
    result["ssh_grants"] = {}
    for path in [Path("/etc/ssh/sshd_config"), *sorted(Path("/etc/ssh/sshd_config.d").glob("*.conf"))]:
        raw = contents(path)
        result["ssh_grants"][str(path)] = None if raw is None else [line.strip() for line in raw.splitlines() if line.strip().lower().startswith(("match ", "allowusers ", "denyusers ", "allowgroups ", "denygroups ", "authorizedkeys", "permitrootlogin ", "passwordauthentication "))]
    result["after"] = {"modules": contents("/proc/modules"), **legacy_table_facts()}
    return result


def normalized(value, context=None):
    """Ignore known nft runtime facts; retain unknown semantics and rule order."""
    if isinstance(value, dict):
        volatile = {"handle"} if context in ("table", "chain", "rule", "set", "map", "counter", "quota", "limit", "flowtable") else set()
        if context == "counter":
            volatile |= {"packets", "bytes"}
        if context == "quota":
            volatile.add("used")
        if context == "elem":
            volatile.add("expires")
        return {k: normalized(v, k) for k, v in value.items()
                if k not in volatile and not (context in (None, "nftables") and k == "metainfo")}
    if isinstance(value, list):
        return [normalized(v, context) for v in value]
    return value


def foreign_safe(items, owned, destinations=None, isolated_bridges=()):
    """Conservative reachability for the required ingress and wg0 relay paths.

    Interface maps can prove a relay branch unreachable. Postrouting also
    requires metadata proof of an isolated private bridge; positive destination
    matches can exclude unrelated container paths. Names carry no trust; unknown
    maps, verdicts and cycles block.
    """
    chains, rules, maps = {}, {}, {}
    for item in items:
        if "metainfo" in item:
            continue
        for kind, value in item.items():
            if not isinstance(value, dict):
                return False
            if value.get("family") not in ("ip", "ip6", "inet"):
                return False
            if value.get("family") == "inet" and value.get("table", value.get("name")) == "latchlane":
                if not owned:
                    return False
                continue
            key = (value.get("family"), value.get("table"), value.get("name", value.get("chain")))
            if kind == "chain":
                chains[key] = value
            elif kind == "rule":
                rules.setdefault(key, []).append(value.get("expr", []))
            elif kind == "map":
                maps[key] = value
            elif kind not in ("table", "set", "element"):
                return False
    # Fixed obligations: outer UDP ingress/replies, inner ICMP echo/replies,
    # and overlay peer relay. Facts only narrow the paths at their position.
    overlay = destinations[0] if destinations else None
    locals_ = destinations[1:] if destinations and len(destinations) > 1 else None

    hub = ipaddress.ip_network(str(overlay.network_address + 1) + "/32") if overlay else None

    def narrow(paths, match, hook):
        paths = set(paths)
        if not isinstance(match, dict):
            return paths
        left, right, op = match.get("left"), match.get("right"), match.get("op")
        payload = left.get("payload", {}) if isinstance(left, dict) else {}
        tcp = op == "==" and (payload.get("protocol") == "tcp" or
              left in ({"meta": {"key": "l4proto"}}, {"payload": {"protocol": "ip", "field": "protocol"}}) and right in ("tcp", 6))
        if tcp:
            paths -= {"ingress", "reply", "inner_input", "inner_reply"}
        if op == "==" and left == {"fib": {"result": "type", "flags": ["daddr"]}} and right == "local":
            paths.discard("relay")
        if op == "==" and payload.get("protocol") == "ip" and payload.get("field") in ("saddr", "daddr"):
            try:
                subnet = ipaddress.ip_network(str(right["prefix"]["addr"]) + "/" + str(right["prefix"]["len"]) if isinstance(right, dict) and set(right) == {"prefix"} else right, strict=True)
                if subnet.version == 4:
                    if overlay and not subnet.overlaps(overlay):
                        paths.discard("relay")
                    inner = "inner_input" if payload["field"] == "daddr" else "inner_reply"
                    peer = "inner_reply" if payload["field"] == "daddr" else "inner_input"
                    if hub and not subnet.overlaps(hub):
                        paths.discard(inner)
                    if overlay and not subnet.overlaps(overlay):
                        paths.discard(peer)
                    local_path = "ingress" if payload["field"] == "daddr" else "reply"
                    if locals_ is not None and all(not subnet.overlaps(n) for n in locals_):
                        paths.discard(local_path)
            except (ValueError, TypeError, KeyError):
                pass
        if isinstance(left, dict) and left.get("meta", {}).get("key") in ("iifname", "oifname") and isinstance(right, str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", right):
            direction = left["meta"]["key"]
            # Only these fixed inner-flow directions have a known wg0 interface.
            known_wg = {"relay"}
            if direction == "iifname" and hook in ("prerouting", "input"):
                known_wg.add("inner_input")
            if direction == "oifname" and hook in ("output", "postrouting"):
                known_wg.add("inner_reply")
            absent = set()
            if direction == "oifname" and hook in ("prerouting", "input"):
                absent = {"inner_input", "relay"}
            if direction == "iifname" and hook in ("output", "postrouting"):
                absent = {"inner_reply"}
            if op == "==" and right != "wg0" or op == "!=" and right == "wg0":
                paths -= known_wg - absent
            if op == "==":
                # Keep the established independent bridge proof for outer UDP.
                paths -= absent
            if op == "==" and right in isolated_bridges:
                paths -= {"ingress", "reply", "inner_input", "inner_reply"}
        return paths

    def visit(key, paths, seen, hook):
        if not paths:
            return True
        if key in seen or key not in chains:
            return False
        chain = chains[key]
        if chain.get("policy", "accept") != "accept":
            return False
        for expressions in rules.get(key, []):
            current = set(paths)
            for expr in expressions:
                if not current:
                    break
                if not isinstance(expr, dict) or len(expr) != 1:
                    return False
                kind, value = next(iter(expr.items()))
                if kind == "match":
                    current = narrow(current, value, hook)
                elif kind in ("jump", "goto"):
                    if not isinstance(value, dict) or not visit((*key[:2], value.get("target")), current, seen | {key}, hook):
                        return False
                elif kind == "vmap":
                    if not isinstance(value, dict) or value.get("key") not in ({"meta": {"key": "iifname"}}, {"meta": {"key": "oifname"}}):
                        return False
                    data = value.get("data")
                    mapping = maps.get((*key[:2], data[1:])) if isinstance(data, str) and data.startswith("@") else None
                    if not mapping or mapping.get("flags", []) != [] or mapping.get("type") != "ifname" or mapping.get("map") != "verdict" or not isinstance(mapping.get("elem"), list):
                        return False
                    for element in mapping["elem"]:
                        if not isinstance(element, list) or len(element) != 2 or not isinstance(element[0], str) or not isinstance(element[1], dict) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", element[0]):
                            return False
                        affected = narrow(current, {"left": value["key"], "op": "==", "right": element[0]}, hook)
                        if not affected:
                            continue
                        verdict = element[1]
                        if set(verdict) in ({"accept"}, {"return"}):
                            continue
                        if set(verdict) != {"jump"} or not isinstance(verdict["jump"], dict) or not visit((*key[:2], verdict["jump"].get("target")), affected, seen | {key}, hook):
                            return False
                elif kind in ("accept", "return"):
                    break
                elif kind not in ("counter", "log"):
                    # Every translation/unknown side effect needs exclusion of
                    # every remaining obligation, including source translations.
                    return False
        return True
    obligations = {"prerouting": {"ingress", "relay", "inner_input"}, "input": {"ingress", "inner_input"},
                   "forward": {"relay"}, "output": {"reply", "inner_reply"}, "postrouting": {"reply", "relay", "inner_reply"}}
    return all(key[0] == "ip6" or key[0] in ("ip", "inet") and
               chain.get("hook") in obligations and visit(key, obligations[chain["hook"]], set(), chain["hook"])
               for key, chain in chains.items() if "hook" in chain)


ADMIN_VERBS = set("install sync start stop restart enable disable status show nft".split())


def sudo_grants(output, foundation=False, complete=False):
    """One strict command-body format; continuation lines are never discarded."""
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    header = r"User latchlane-admin may run the following commands on [A-Za-z0-9_.-]+:"
    headers = [i for i, line in enumerate(lines) if re.fullmatch(header, line)]
    if headers:
        if len(headers) != 1:
            return None
        prefix = lines[:headers[0]]
        if prefix and (not re.fullmatch(r"Matching Defaults entries for latchlane-admin on [A-Za-z0-9_.-]+:", prefix[0]) or
                       any(line.startswith("(") or line.endswith(":") or "NOPASSWD" in line for line in prefix[1:])):
            return None
        lines = lines[headers[0]+1:]
    grants = set()
    for line in lines:
        if foundation and line == "(ALL) NOPASSWD: ALL":
            grants.add("foundation")
            continue
        match = re.fullmatch(r"\(root\) ((?:(?:NOPASSWD|PASSWD|NOSETENV|SETENV):\s*)+)/usr/local/sbin/latchlane-admin ([a-z]+)", line)
        if match:
            tags = re.findall(r"([A-Z]+):", match[1])
            password = [tag for tag in tags if tag in ("NOPASSWD", "PASSWD")]
            environment = [tag for tag in tags if tag in ("NOSETENV", "SETENV")]
            if not password or password[-1] != "NOPASSWD" or not environment or environment[-1] != "NOSETENV":
                return None
        if not match or match[2] not in ADMIN_VERBS:
            return None
        grants.add(match[2])
    if complete and grants != ADMIN_VERBS:
        return None
    return grants


def pending_admin(host, droplet_id, grants):
    admin = host["admin"]
    journal = host.get("install_journal")
    return bool(journal and journal["data"].get("account_pending") is True
                and journal["data"].get("target_sha256") == target_fingerprint(droplet_id, host.get("machine_hash", ""))
                and admin.get("password_locked") is True and admin.get("uid", 0) > 0
                and admin.get("groups", {}).get("ok") is True
                and set(admin["groups"].get("stdout", "").split()) == {"latchlane-admin"}
                and grants == set() and admin.get("sudo", {}).get("no_grants") is True)


def assess(host, overlay, droplet_id):
    captured = {}
    for name in ("routes", "links", "addresses"):
        try:
            value = json.loads(host[name]["stdout"])
            captured[name] = value if isinstance(value, list) and all(isinstance(item, dict) for item in value) else None
        except (ValueError, KeyError, TypeError):
            captured[name] = None
    routes, links, addresses = (captured[name] for name in ("routes", "links", "addresses"))
    checks = {}
    checks["root_probe"] = host.get("probe_uid") == 0
    checks["os"] = 'ID=ubuntu\n' in (host["os_release"] or "") and 'VERSION_ID="24.04"' in (host["os_release"] or "")
    checks["architecture"] = host["architecture"] in ("x86_64", "aarch64")
    checks["identity"] = host.get("droplet_id") == droplet_id
    checks["kernel"] = host["wireguard_kernel"]
    checks["tools"] = all(host["tools"].values())
    # Compare module names, not volatile reference counts.
    checks["probe_read_only"] = host["before"]["modules"] is not None and host["after"]["modules"] is not None and (sorted(line.split()[0] for line in (host["before"]["modules"] or "").splitlines()) == sorted(line.split()[0] for line in (host["after"]["modules"] or "").splitlines()) and all(host["before"][key] == host["after"][key] for key in ("tables", "tables6")))
    checks["forwarding_persistence"] = forwarding_safe(host.get("sysctl_sources"))
    checks["forwarding_live"] = forwarding_live_safe(host, links=links if links is not None else {})
    checks["forwarding_known"] = host["ip_forward"] in ("0\n", "1\n") and all(v in ("0\n", "1\n", "2\n") for v in host["rp_filter"].values())
    checks["global_loader"] = all(loader_off(host[name]) for name in ("global_nft", "firewalld")) and (loader_off(host["ufw"]) or ufw_inert(host))
    network = ipaddress.ip_network(overlay)
    try:
        if routes is None or addresses is None or links is None:
            raise ValueError("unknown_network_inventory")
        overlaps = [r for r in routes if r.get("dst") not in (None, "default") and ipaddress.ip_network(r["dst"], strict=False).overlaps(network) and r.get("dev") != "wg0"]
        wg = [a for a in addresses if a["ifname"] == "wg0"]
        checks["routes"] = host["routes"]["ok"] and not overlaps and stock_rules(host.get("rules4"))
        pinned = host.get("hub_policy")
        owner = host.get("table_owner")
        owned_wg = bool(pinned and owner and pinned["data"] == {"overlay_cidr": overlay, "interface": "wg0", "port": 51820} and owner["data"] == pinned["data"])
        journal = host.get("install_journal")
        expected = {"overlay_cidr": overlay, "interface": "wg0", "port": 51820}
        pending = bool(journal and journal["data"].get("schema_version") == 1 and journal["data"].get("wg_pending") is True
                       and journal["data"].get("wg_policy") == expected
                       and journal["data"].get("target_sha256") == target_fingerprint(droplet_id, host.get("machine_hash", ""))
                       and pending_wg_safe(host.get("wg_pending_disk"))
                       and all(pin is None or pin["data"] == expected for pin in (pinned, owner)))
        metadata = host.get("wg_metadata")
        definition = host.get("wg_definition", {})
        fields = dict(line.split("=", 1) for line in definition.get("stdout", "").splitlines() if "=" in line)
        stock = definition.get("ok") is True and fields.get("FragmentPath") in ("/lib/systemd/system/wg-quick@.service", "/usr/lib/systemd/system/wg-quick@.service")
        drops = fields.get("DropInPaths", "unknown").split()
        definition_safe = wg_definition_safe(definition, owned_wg)
        cache_absent = (service_state(host["wg_unit"]) == "absent" and fields.get("FragmentPath") == "" and fields.get("DropInPaths") == ""
                        and (definition.get("ok") or definition.get("returncode") == 1))
        definition_safe = definition_safe or not owned_wg and cache_absent
        pending_definition = pending and not wg and (stock and drops in ([], [WG_DROPIN]) or cache_absent)
        unused = bool(metadata is not None and not any(metadata.values()) and loader_off(host["wg_unit"]) and definition_safe and pending_wg_safe(host.get("wg_pending_disk")))
        if journal and journal["data"].get("wg_pending") is True and not pending:
            definition_safe = False
        live_owned = not wg
        if wg and host.get("links", {}).get("ok"):
            wg_links = [link for link in links if link.get("ifname") == "wg0"]
            receipt = host.get("activation_owner")
            if len(wg_links) == 1 and type(wg_links[0].get("ifindex")) is int and wg_links[0]["ifindex"] > 0 and host.get("boot_id"):
                live_owned = bool(receipt and receipt["data"] == {
                    "interface": "wg0", "ifindex": wg_links[0]["ifindex"], "kind": "wireguard", "port": 51820,
                    "boot_id": host["boot_id"].strip()} and wg_links[0].get("linkinfo", {}).get("info_kind") == "wireguard"
                    and host.get("wg_listen", {}).get("ok") and host["wg_listen"]["stdout"].strip() == "51820")
        policy_pending = bool(journal and journal["data"].get("schema_version") == 1
                              and journal["data"].get("target_sha256") == target_fingerprint(droplet_id, host.get("machine_hash", ""))
                              and journal["data"].get("wg_policy") == expected
                              and POLICY_UNIT in journal["data"].get("pending", [])
                              and all(pin is None or pin["data"] == expected for pin in (pinned, owner)))
        checks["policy_service"] = policy_recipe_safe(host, owned_wg or policy_pending, policy_pending) or policy_pending and policy_recipe_safe(host)
        checks["wg0_owner"] = live_owned and host["addresses"]["ok"] and (owned_wg and (definition_safe or pending_definition) or not wg and (unused or pending_definition))
        listeners = host["listeners"]["stdout"].splitlines()
        occupied = any(line.split()[0] in ("udp", "udp6") and "port=51820 " in line for line in listeners)
        live_port_owned = (bool(wg) and checks["wg0_owner"] and host.get("wg_listen", {}).get("ok") is True
                           and host["wg_listen"]["stdout"].strip() == "51820" and host.get("links", {}).get("ok") is True
                           and any(link.get("ifname") == "wg0" and link.get("linkinfo", {}).get("info_kind") == "wireguard"
                                   for link in links))
        checks["udp_available"] = host["listeners"]["ok"] and (not occupied or live_port_owned)
    except (ValueError, KeyError, TypeError):
        checks.update(routes=False, wg0_owner=False, udp_available=False, policy_service=False)
    try:
        nft = json.loads(host["nft"]["stdout"])["nftables"]
        if not isinstance(nft, list):
            raise ValueError("unknown_ruleset")
        owned = host.get("table_owner")
        dedicated = any(any(v.get("table", v.get("name")) == "latchlane" and v.get("family") == "inet" for v in item.values() if isinstance(v, dict)) for item in nft)
        checks["table_ownership"] = not dedicated or bool(owned and host.get("hub_policy") and owned["data"] == host["hub_policy"]["data"])
        destinations = [network]
        if not host["addresses"]["ok"]:
            raise ValueError("unknown_local_endpoints")
        if routes is None or links is None or addresses is None:
            raise ValueError("unknown_network_inventory")
        bridges = set()
        if host.get("links", {}).get("ok"):
            for link in links:
                if link.get("linkinfo", {}).get("info_kind") != "bridge":
                    continue
                name = link["ifname"]
                bridge_routes = [route for route in routes if route.get("dev") == name and route.get("dst") not in (None, "default") and ipaddress.ip_network(route["dst"], strict=False).version == 4]
                all_routes = [route for route in routes if route.get("dev") == name]
                if any(route.get("dst") in (None, "default") for route in all_routes):
                    continue
                # A bridge is irrelevant to public UDP reply routing only when
                # every route through it is explicitly private and non-default.
                if bridge_routes and all(route.get("dst") not in (None, "default") and ipaddress.ip_network(route["dst"], strict=False).is_private for route in bridge_routes):
                    bridges.add(name)
        for address in addresses:
            if address.get("ifname") in bridges:
                continue
            for info in address.get("addr_info", []):
                if info.get("family") == "inet":
                    destinations.append(ipaddress.ip_network(info["local"] + "/32", strict=True))
        safe = foreign_safe(nft, checks["table_ownership"], destinations, bridges)
        checks["foreign_policy"] = host["nft"]["ok"] and safe and legacy_inventory(host) and all(
            value["ok"] and legacy_safe(value["stdout"], destinations, bridges,
                "ip6" if name == "tables6" else "ip" if name == "tables" else "unknown")
            for name, value in host["legacy"].items())
    except (ValueError, KeyError, TypeError):
        checks.update(foreign_policy=False, table_ownership=False)
    docker = service_state(host["docker_service"])
    checks["docker_inventory"] = docker in ("inactive", "absent")
    if docker == "active":
        try:
            checks["docker_inventory"] = all(host[k]["ok"] for k in ("docker_info", "docker_containers", "docker_networks")) and all(x["ok"] for x in host["docker_subnets"])
            docker_backend(host["docker_info"]["stdout"])
            safe = True
            for result in host["docker_subnets"]:
                configs = json.loads(result["stdout"])
                if configs is None:  # documented host/none IPAM.Config
                    configs = []
                if not isinstance(configs, list):
                    raise ValueError("unknown_ipam")
                for config in configs:
                    if not isinstance(config, dict) or ("Subnet" in config and not isinstance(config["Subnet"], str)):
                        raise ValueError("unknown_ipam")
                    if config.get("Subnet"):
                        subnet = ipaddress.ip_network(config["Subnet"])
                        if subnet.version == 4 and subnet.overlaps(network):
                            safe = False
            checks["docker_routes"] = safe
        except (ValueError, KeyError, TypeError):
            checks.update(docker_inventory=False, docker_routes=False)
    admin = host["admin"]
    checks["admin_groups"] = not admin["present"] or admin.get("password_locked") is True and admin["uid"] != 0 and admin["groups"]["ok"] and set(admin["groups"]["stdout"].split()) == {"latchlane-admin"}
    grants = admin_grants(admin)
    partial = pending_admin(host, droplet_id, grants)
    checks["admin_sudo"] = not admin["present"] or grants is not None and (bool(grants) and admin["sudo"]["ok"] or partial)
    checks["sshd_inventory"] = host["sshd"]["ok"]
    try:
        startup = host["ssh_startup"]
        fields = dict(line.split("=", 1) for line in startup["stdout"].splitlines() if "=" in line)
        # An active daemon's provenance cannot be proved from this child probe.
        # Check its known startup recipe here, then require fresh caller proof.
        recipe = {**fields, "ActiveState": "inactive", "MainPID": "0"}
        stock_ssh_recipe(recipe, host["ssh_defaults"])
        checks["sshd_inventory"] &= startup["ok"] and fields.get("ActiveState") in ("active", "inactive")
    except (ValueError, KeyError, TypeError, AttributeError):
        checks["sshd_inventory"] = False
    dedicated_key = any("authorizedkeysfile /etc/latchlane-ssh/authorized_keys" == line.lower() for lines in host.get("ssh_grants", {}).values() if lines is not None for line in lines)
    checks["admin_key_access"] = not dedicated_key or host.get("admin_key_access") is True
    return checks


if __name__ == "__main__":
    try:
        data = snapshot()
        # Invoked only by the owner, with an isolated standard-library interpreter.
        data["probe_uid"] = os.geteuid()
        print(json.dumps(data, sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError):
        print('{"error":"probe_failed"}')
        sys.exit(1)
