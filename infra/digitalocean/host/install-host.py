"""Approved owner installation. No cloud credential or canonical state is accepted."""
import datetime
import base64
from contextlib import contextmanager
import glob
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import shlex
import stat
import subprocess
import sys
import tempfile

HOST = Path(__file__).resolve().parent
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C"}
STATE = Path("/var/lib/latchlane")
MODULES = {}
ISOLATION_FILES = {
    "/usr/local/lib/latchlane/latchlane-admin.py", "/usr/local/sbin/latchlane-admin",
    "/usr/local/sbin/latchlane-policy", "/etc/latchlane/latchlane.nft",
    "/etc/systemd/system/latchlane-nft.service",
    "/etc/systemd/system/wg-quick@wg0.service.d/10-latchlane.conf",
    "/usr/local/lib/latchlane/policy-reference.nft",
    "/etc/latchlane/hub.json", "/etc/latchlane/table-owner.json",
}
REQUIRED = {"intended_firewall_applies", "udp_covered", "weekly_backups", "root_probe", "os", "architecture", "identity", "kernel", "tools", "probe_read_only", "forwarding_known", "forwarding_persistence", "forwarding_live", "policy_service", "global_loader", "routes", "wg0_owner", "udp_available", "foreign_policy", "table_ownership", "admin_key_access", "docker_inventory", "admin_groups", "admin_sudo", "sshd_inventory", "owner_recovery", "website_health"}


class Blocked(Exception):
    pass


def module(name):
    if name in MODULES:
        return MODULES[name]
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), HOST / (name + ".py"))
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    MODULES[name] = value
    return value


AdminRejected = module("latchlane-admin").Rejected


def command(argv, check=True):
    result = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV, timeout=180, check=False)
    if check and result.returncode:
        raise Blocked("command_failed")
    return result


def fresh(timestamp, seconds=1800):
    parsed = datetime.datetime.fromisoformat(timestamp)
    if parsed.tzinfo is None or parsed.utcoffset() != datetime.timedelta(0):
        raise Blocked("timestamp_requires_utc_offset")
    age = (datetime.datetime.now(datetime.timezone.utc) - parsed).total_seconds()
    return 0 <= age <= seconds


def source_digest():
    return module("host-probe").source_fingerprint(HOST)


def checks_accepted(checks, request, *, before_packages):
    """Only explicitly approved initial package installation may lack tools."""
    exempt_tools = before_packages and request["action"] == "install" and request["install_packages"] is True
    return all(value is True for name, value in checks.items() if not (exempt_tools and name == "tools"))


def validate_request(request):
    fields = {"schema_version", "action", "preflight", "approved_source_sha256", "approved_inputs_sha256", "approved_target_sha256", "droplet_id", "overlay_cidr", "ssh_public_key", "install_packages", "restrict_admin", "hardening_evidence"}
    if set(request) != fields or request["schema_version"] != 1 or request["action"] not in ("install", "harden"):
        raise Blocked("invalid_request")
    report = request["preflight"]
    if report["schema_version"] != 1 or not fresh(report["timestamp"]):
        raise Blocked("stale_preflight")
    for name in ("source", "inputs", "target"):
        value = request["approved_" + name + "_sha256"]
        if not re.fullmatch(r"[a-f0-9]{64}", value) or report[name + "_sha256"] != value:
            raise Blocked("approval_fingerprint_mismatch")
    if source_digest() != report["source_sha256"]:
        raise Blocked("source_mismatch")
    checks = report["checks"]
    if request["action"] == "harden" and request["install_packages"] is not False:
        raise Blocked("hardening_cannot_install_packages")
    if not REQUIRED.issubset(checks) or not checks_accepted(checks, request, before_packages=True):
        raise Blocked("preflight_failed")
    if not re.fullmatch(r"[1-9][0-9]{0,9}", request["droplet_id"]) or int(request["droplet_id"]) > 2147483647:
        raise Blocked("invalid_target")
    import ipaddress
    network = ipaddress.ip_network(request["overlay_cidr"], strict=True)
    if network.version != 4 or not 24 <= network.prefixlen <= 29 or not str(network).startswith("10."):
        raise Blocked("invalid_overlay")
    # The prepared public input hash binds these exact policy values via an approval manifest.
    if not re.fullmatch(r"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-P][A-Za-z0-9+/]{42}", request["ssh_public_key"]):
        raise Blocked("invalid_public_key")
    pinned = module("host-probe").policy_fingerprint(request["overlay_cidr"], request["ssh_public_key"])
    if report["policy_sha256"] != pinned:
        raise Blocked("public_policy_mismatch")
    context = report["ssh_context"]
    validate_context(context)
    if context["user"] != report["owner_identity"]["user"]:
        raise Blocked("owner_context_mismatch")
    identity = report["owner_identity"]
    if identity.get("uid") == 0 or identity.get("user") == "root":
        if (request["action"] != "install" or identity != {"uid": 0, "user": "root"}
                or report.get("recovery_key_login") is not True or report.get("owner_nonroot_key_login") is not False):
            raise Blocked("nonroot_owner_required_for_hardening")
    return network


def mkdir(path, mode):
    path = Path(path)
    if path.exists() or path.is_symlink():
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise Blocked("unsafe_owned_directory")
        if (mode == 0o700 or path == Path("/etc/latchlane-ssh")) and stat.S_IMODE(info.st_mode) != mode:
            os.chmod(path, mode)
        return
    parent = path.parent
    if not parent.exists():
        mkdir(parent, 0o755)
    info = parent.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise Blocked("unsafe_parent")
    path.mkdir(mode=mode)
    os.chmod(path, mode)


def verify_owner(host, request):
    identity = request["preflight"].get("owner_identity", {})
    user, uid = identity.get("user"), identity.get("uid")
    if uid == 0 or user == "root":
        report = request["preflight"]
        if (os.geteuid() != 0 or type(uid) is not int or uid != 0 or user != "root"
                or pwd.getpwnam(user).pw_uid != 0 or pwd.getpwuid(0).pw_name != "root"
                or request["action"] != "install" or report.get("recovery_key_login") is not True
                or report.get("owner_nonroot_key_login") is not False
                or report.get("ssh_context", {}).get("user") != "root"):
            raise Blocked("distinct_owner_repair_required")
        return
    if (os.geteuid() != 0 or type(uid) is not int or uid <= 0 or user in (None, "root", "latchlane-admin")
            or pwd.getpwnam(user).pw_uid != uid or host["admin"].get("uid") == uid):
        raise Blocked("distinct_owner_repair_required")
    grants = command(["/usr/bin/sudo", "-n", "-l", "-U", user]).stdout.decode().splitlines()
    if not any(line.strip() in ("(ALL) NOPASSWD: ALL", "(ALL : ALL) NOPASSWD: ALL", "(root) NOPASSWD: ALL") for line in grants):
        raise Blocked("owner_full_repair_grant_required")


def existing_admin(host, request):
    admin = host["admin"]
    if not admin["present"]:
        return
    grants = module("host-probe").admin_grants(admin)
    if grants is None:
        raise Blocked("unexpected_admin_sudo_grant")
    if not grants and (request["action"] != "install" or not module("host-probe").pending_admin(host, request["droplet_id"], grants)):
        raise Blocked("unapproved_pending_admin")
    if "foundation" in grants and (request["action"] != "install" or not request["restrict_admin"]):
        raise Blocked("admin_restriction_approval_required")
    if not admin["groups"]["ok"] or set(admin["groups"]["stdout"].split()) != {"latchlane-admin"}:
        raise Blocked("unexpected_admin_group")


def public_read(path, admin, limit=65536):
    admin.secure(str(Path(path).parent), True)
    info = Path(path).lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or info.st_nlink != 1:
        raise Blocked("unsafe_public_file")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
            raise Blocked("unsafe_public_file")
        raw = file.read(limit + 1)
    if len(raw) > limit:
        raise Blocked("owned_file_too_large")
    return raw


def read_journal(admin, path):
    # Two bounded 64 KiB SSH preimages plus base64 and ordinary install metadata.
    admin.secure(path)
    return public_read(path, admin, 256 * 1024)


def reload_ssh(request=None):
    state = command(["/usr/bin/systemctl", "show", "ssh.service", "--property=ActiveState", "--value"]).stdout.decode().strip()
    if request is not None:
        validate_request(request)
        if request["action"] == "harden":
            hardening_contexts(request)
    if state == "active":
        command(["/usr/bin/systemctl", "reload", "ssh.service"])
    elif state != "inactive":
        raise Blocked("unknown_ssh_service_state")


def restore_ssh(path, previous, writer):
    admin = writer.admin
    attempt = writer.journal.get("ssh_attempts", {}).get(str(path))
    current = public_read(str(path), admin)
    if not attempt or hashlib.sha256(current).hexdigest() != attempt["intended_sha256"]:
        raise Blocked("ssh_preimage_owner_recovery_required")
    if previous is None:
        path.unlink(missing_ok=True)
        durable_directory(path.parent)
    else:
        # Corrective restoration is allowed even if the failed attempt expired.
        mode = writer.journal["ssh_attempts"][str(path)].get("previous_mode", 0o644)
        admin.atomic(str(path), previous, mode, existing_public=True)
    command(["/usr/sbin/sshd", "-t"])
    reload_ssh()


def validate_sudoers(raw, directory):
    with tempfile.NamedTemporaryFile(dir=directory) as candidate:
        candidate.write(raw)
        candidate.flush()
        command(["/usr/sbin/visudo", "-cf", candidate.name])


def publish_grants(request, write, foundation, bounded):
    # Publish/validate bounded recovery BEFORE touching the recognized full grant.
    raw = (HOST / "sudoers-latchlane-admin").read_bytes()
    validate_sudoers(raw, STATE)
    validate_request(request)
    write(str(bounded), raw, 0o440)
    command(["/usr/sbin/visudo", "-c"])
    if foundation.exists():
        lines = foundation.read_text().splitlines(keepends=True)
        kept = [line for line in lines if line.strip() != "latchlane-admin ALL=(ALL) NOPASSWD:ALL"]
        if kept != lines:
            if request["restrict_admin"] is not True:
                raise Blocked("admin_restriction_approval_required")
            validate_request(request)
            write(str(foundation), "".join(kept).encode(), 0o440)


def verify_admin_privileges():
    groups = command(["/usr/bin/id", "-nG", "latchlane-admin"]).stdout.decode().split()
    if set(groups) != {"latchlane-admin"} or pwd.getpwnam("latchlane-admin").pw_uid == 0:
        raise Blocked("unexpected_admin_group_or_uid")
    output = command(["/usr/bin/sudo", "-n", "-l", "-U", "latchlane-admin"]).stdout.decode()
    if module("host-probe").sudo_grants(output, complete=True) is None:
        raise Blocked("unexpected_effective_admin_grant")


def validate_context(context):
    import ipaddress
    if set(context) != {"user", "host", "addr", "laddr", "lport"} or any(not isinstance(v, str) or not re.fullmatch(r"[A-Za-z0-9_.:@-]+", v) for v in context.values()):
        raise Blocked("invalid_match_context")
    ipaddress.ip_address(context["addr"])
    ipaddress.ip_address(context["laddr"])
    if not context["lport"].isdigit() or not 1 <= int(context["lport"]) <= 65535:
        raise Blocked("invalid_match_context")


def hardening_contexts(request):
    evidence = request["hardening_evidence"]
    if not evidence or not fresh(evidence["timestamp"], 900) or not all(evidence.get(k) is True for k in ("owner_nonroot_key_login", "admin_fresh_key_login")) or evidence.get("site_deployments") != [True, True]:
        raise Blocked("hardening_login_and_deployment_gate_pending")
    for name in ("source", "inputs", "target"):
        if evidence[name + "_sha256"] != request["approved_" + name + "_sha256"]:
            raise Blocked("hardening_evidence_mismatch")
    contexts = evidence["match_contexts"]
    if len(contexts) < 4:
        raise Blocked("missing_match_contexts")
    for context in contexts:
        validate_context(context)
    if evidence.get("owner_user") != request["preflight"]["owner_identity"]["user"]:
        raise Blocked("owner_context_mismatch")
    users = {context["user"] for context in contexts}
    # Evidence names the established owner and both independent site identities.
    required_users = {evidence.get("owner_user"), "latchlane-admin", *evidence.get("site_users", [])}
    if (len(evidence.get("site_users", [])) != 2 or len(required_users) != 4
            or None in required_users or "root" in required_users or not required_users.issubset(users)):
        raise Blocked("missing_distinct_identity_contexts")
    # Root must be checked under every relevant address/host Match condition too.
    contexts = contexts + [{**context, "user": "root"} for context in contexts]
    return contexts


def stock_ssh_recipe(fields, defaults, argv=None, serving=False):
    try:
        module("host-probe").stock_ssh_recipe(fields, defaults, argv, serving)
    except ValueError as error:
        raise Blocked(str(error)) from None


def ssh_startup():
    raw = command(["/usr/bin/systemctl", "show", "ssh.service", "--property=FragmentPath,DropInPaths,Environment,EnvironmentFiles,ExecStart,ActiveState,MainPID"]).stdout.decode()
    fields = dict(line.split("=", 1) for line in raw.splitlines() if "=" in line)
    defaults = public_read("/etc/default/ssh", module("latchlane-admin")).decode()
    argv, serving = None, False
    if fields.get("ActiveState") == "active":
        pid = int(fields.get("MainPID", "0"))
        if pid <= 1 or Path(f"/proc/{pid}/exe").resolve() != Path("/usr/sbin/sshd").resolve():
            raise Blocked("unknown_serving_sshd")
        argv = Path(f"/proc/{pid}/cmdline").read_bytes().rstrip(b"\0").decode().split("\0")
        # The approved owner connection must descend from this service listener.
        current = os.getpid()
        for _ in range(64):
            if current == pid:
                serving = True
                break
            status = Path(f"/proc/{current}/status").read_text()
            parent = re.search(r"^PPid:\s+([0-9]+)$", status, re.M)
            if not parent or int(parent[1]) <= 1:
                break
            current = int(parent[1])
    elif fields.get("ActiveState") == "inactive":
        # A console may approve the proven next-activation recipe. An unknown
        # independently serving SSH daemon cannot borrow the inactive unit's policy.
        if not os.isatty(0):
            raise Blocked("inactive_ssh_requires_console")
        current = os.getpid()
        for _ in range(64):
            if Path(f"/proc/{current}/exe").resolve().name == "sshd":
                raise Blocked("unknown_serving_sshd")
            status = Path(f"/proc/{current}/status").read_text()
            parent = re.search(r"^PPid:\s+([0-9]+)$", status, re.M)
            if not parent:
                raise Blocked("unknown_serving_sshd")
            if int(parent[1]) <= 1:
                break
            current = int(parent[1])
        else:
            raise Blocked("unknown_serving_sshd")
    stock_ssh_recipe(fields, defaults, argv, serving)


def publish_ssh(request, writer, path, content, validate):
    """The two fixed drop-ins share protected intent, publication and restoration."""
    previous = writer.ssh_preimage(str(path), content)
    label = "ssh_hardening" if path.name == "00-latchlane.conf" else "ssh_account_dropin"
    try:
        changed = writer.write(str(path), content, 0o644)
        command(["/usr/sbin/sshd", "-t"])
        validate()
        if changed:
            reload_ssh(request)
    except (Blocked, AdminRejected, OSError, subprocess.SubprocessError) as error:
        if getattr(error, "published", False) or writer.published.get(str(path), False):
            restore_ssh(path, previous, writer)
            raise Blocked(label + "_restored") from None
        raise Blocked(label + "_not_published") from None


def conditional_authentication_safe(path, reader, expand=glob.glob, routine=False):
    """Small conservative Include/Match audit; no context sampling proves globals."""
    forbidden = {"permitrootlogin", "passwordauthentication", "kbdinteractiveauthentication",
                 "challengeresponseauthentication"}
    routine_settings = {"authorizedkeysfile": ["/etc/latchlane-ssh/authorized_keys"],
                        "authorizedkeyscommand": ["none"], "trustedusercakeys": ["none"],
                        "authenticationmethods": ["publickey"], "pubkeyauthentication": ["yes"]}
    visited = 0
    def scan(filename, conditional, ancestors, routine_scope=True):
        nonlocal visited
        visited += 1
        if visited > 128 or filename in ancestors:
            raise Blocked("unknown_sshd_include_semantics")
        try:
            lines = reader(filename).decode("utf-8").splitlines()
        except UnicodeError:
            raise Blocked("unknown_sshd_config_encoding") from None
        for line in lines:
            try:
                words = shlex.split(line, comments=True)
            except ValueError:
                raise Blocked("unknown_sshd_config_semantics") from None
            if not words:
                continue
            # sshd accepts keyword=value as well as whitespace separators.
            head, _, attached = words[0].partition("=")
            directive, args = head.lower(), ([attached] if attached else []) + words[1:]
            if args and args[0].startswith("="):
                args = ([args[0][1:]] if args[0][1:] else []) + args[1:]
            if directive == "match":
                # Every conditional branch is audited, including Match all.
                # No attempt to enumerate representative users or addresses.
                criteria = {"user", "group", "host", "address", "localaddress", "localport"}
                if not (len(args) == 1 and args[0].lower() == "all" or
                        len(args) > 0 and len(args) % 2 == 0 and
                        all(args[i].lower() in criteria for i in range(0, len(args), 2))):
                    raise Blocked("unknown_sshd_match_semantics")
                conditional = True
                # Only literal User lists that exclude the routine account prove
                # a foreign branch irrelevant. Other criteria remain possible.
                users = next((args[i+1].split(",") for i in range(0, len(args)-1, 2) if args[i].lower() == "user"), None)
                routine_scope = (users is None or "latchlane-admin" in users or
                                 any(not re.fullmatch(r"[A-Za-z0-9_.-]+", user) for user in users))
            elif directive == "include":
                if not args:
                    raise Blocked("unknown_sshd_include_semantics")
                for pattern in args:
                    if not pattern.startswith("/") or any(c in pattern for c in ("%", "~", "$")):
                        raise Blocked("unknown_sshd_include_semantics")
                    for included in sorted(expand(pattern)):
                        # Include inherits this scope but returns to its caller at EOF.
                        scan(included, conditional, ancestors | {filename}, routine_scope)
            elif conditional:
                values = [arg.lower() for arg in args]
                if routine and routine_scope and directive in routine_settings and (args if directive == "authorizedkeysfile" else values) != routine_settings[directive]:
                    raise Blocked("conditional_admin_credential_exception")
                if not routine and directive in forbidden and values != ["no"]:
                    raise Blocked("conditional_sshd_authentication_requires_owner_review")
    scan(str(path), False, set())


def harden(request, writer):
    admin = writer.admin
    contexts = hardening_contexts(request)
    path = Path("/etc/ssh/sshd_config.d/00-latchlane.conf")
    content = b"PermitRootLogin no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"
    ssh_startup()
    conditional_authentication_safe("/etc/ssh/sshd_config", lambda name: public_read(name, admin))
    validate_request(request)
    hardening_contexts(request)
    def validate():
        for context in [None, *contexts]:
            argv = ["/usr/sbin/sshd", "-T"] + (["-C", ",".join(f"{k}={v}" for k, v in context.items())] if context is not None else [])
            settings = command(argv).stdout.decode().splitlines()
            if not all(setting in settings for setting in ("permitrootlogin no", "passwordauthentication no", "kbdinteractiveauthentication no")):
                raise Blocked("effective_sshd_policy_mismatch")
        conditional_authentication_safe("/etc/ssh/sshd_config", lambda name: public_read(name, admin))
    publish_ssh(request, writer, path, content, validate)


def durable_file(path):
    with open(path, "rb") as file:
        os.fsync(file.fileno())
    durable_directory(Path(path).parent)


def durable_directory(path):
    fd = os.open(str(path), os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class OwnedFiles:
    def __init__(self, admin, journal, persist):
        self.admin, self.journal, self.persist = admin, journal, persist
        self.isolation_mutated = False
        self.published = {}
        self.recovered_ssh = set()
        self.ssh_expected = {}

    def ssh_preimage(self, path, raw):
        if path not in ("/etc/ssh/sshd_config.d/00-latchlane.conf", "/etc/ssh/sshd_config.d/10-latchlane-admin.conf"):
            raise Blocked("unknown_ssh_owned_path")
        current = public_read(path, self.admin) if os.path.lexists(path) else None
        self.recovered_ssh.discard(path)
        attempts = self.journal.setdefault("ssh_attempts", {})
        if not isinstance(attempts, dict):
            raise Blocked("ssh_preimage_owner_recovery_required")
        attempt = attempts.get(path)
        intended = hashlib.sha256(raw).hexdigest()
        if path in attempts:
            fields = {"target_sha256", "intended_sha256", "previous"}
            if (not isinstance(attempt, dict) or set(attempt) not in (fields, fields | {"previous_mode"})
                    or attempt["target_sha256"] != self.journal["target_sha256"]):
                raise Blocked("ssh_preimage_owner_recovery_required")
            if path not in self.journal["pending"] and (current is None or hashlib.sha256(current).hexdigest() != attempt["intended_sha256"]):
                raise Blocked("ssh_preimage_owner_recovery_required")
        if path in attempts and path in self.journal["pending"]:
            if attempt["intended_sha256"] != intended:
                raise Blocked("ssh_preimage_owner_recovery_required")
            previous = base64.b64decode(attempt["previous"], validate=True) if attempt["previous"] is not None else None
            if previous is not None and len(previous) > 65536:
                raise Blocked("ssh_preimage_owner_recovery_required")
            if current != raw and current != previous:
                raise Blocked("ssh_preimage_owner_recovery_required")
            if path in self.journal["pending"] and current == raw:
                self.recovered_ssh.add(path)
            self.ssh_expected[path] = current
            return previous
        if path in self.journal["pending"]:
            raise Blocked("ssh_preimage_owner_recovery_required")
        current_mode = stat.S_IMODE(Path(path).lstat().st_mode) if current is not None else None
        attempts[path] = {"target_sha256": self.journal["target_sha256"], "intended_sha256": intended,
                          "previous": base64.b64encode(current).decode() if current is not None else None,
                          "previous_mode": current_mode}
        if current != raw or current_mode != 0o644:
            # Intent and preimage become pending together, including a crash
            # before write() reaches its rename. Healthy unchanged files stay idle.
            self.journal["pending"].append(path)
        self.persist()  # Protected 0600 journal, before any SSH rename.
        self.ssh_expected[path] = current
        return current

    def write(self, path, raw, mode=0o600):
        admin, journal, persist = self.admin, self.journal, self.persist
        self.published[path] = False
        mkdir(Path(path).parent, 0o755 if not path.startswith(("/etc/latchlane/", "/usr/local/lib/latchlane/", "/var/lib/latchlane/")) else 0o700)
        if Path(path).exists() or Path(path).is_symlink():
            # Public assets may have 0644; inspect with privileged parents but explicit public mode.
            admin.secure(str(Path(path).parent), True)
            info = Path(path).lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or info.st_nlink != 1:
                raise Blocked("unsafe_owned_file")
            old = public_read(path, admin)
            if path == "/etc/sysctl.d/90-latchlane.conf" and not module("host-probe").latchlane_sysctl_only(old.decode("utf-8")):
                raise Blocked("reserved_sysctl_owner_reconciliation_required")
            if path in self.ssh_expected and old != self.ssh_expected[path]:
                raise Blocked("ssh_preimage_owner_recovery_required")
            if old == raw and stat.S_IMODE(info.st_mode) == mode:
                if path in ISOLATION_FILES and path in journal["pending"]:
                    self.isolation_mutated = True  # unfinished publication still requires repair
                if path in journal["pending"]:
                    # A visible rename is not evidence that its directory entry survived.
                    durable_file(path)
                self.published[path] = path in self.recovered_ssh
                return path in journal["pending"]
        else:
            old = None
            if path in self.ssh_expected and self.ssh_expected[path] is not None:
                raise Blocked("ssh_preimage_owner_recovery_required")
        journal["files"].setdefault(path, {"existed": old is not None, "original_sha256": hashlib.sha256(old).hexdigest() if old is not None else None})
        if path not in journal["pending"]:
            journal["pending"].append(path)
        persist()
        try:
            admin.atomic(path, raw, mode)
        except AdminRejected as error:
            if path in ISOLATION_FILES and getattr(error, "published", False):
                self.isolation_mutated = True
            raise
        if path in ISOLATION_FILES:
            self.isolation_mutated = True
        self.published[path] = True
        if path in self.ssh_expected:
            self.ssh_expected[path] = raw
        return True


def inactive_console_runtime(host, request):
    # This is an approved installer prerequisite, never part of the read-only probe.
    validate_request(request)
    verify_owner(host, request)
    ssh_startup()  # verifies actual console ancestry and stock recipe
    fields = dict(line.split("=", 1) for line in host["ssh_startup"]["stdout"].splitlines() if "=" in line)
    if request["action"] != "install" or fields.get("ActiveState") != "inactive":
        raise Blocked("inactive_ssh_requires_console")
    runtime = Path("/run/sshd")
    parent = runtime.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0 or parent.st_mode & 0o022:
        raise Blocked("unsafe_ssh_runtime")
    if not os.path.lexists(runtime):
        runtime.mkdir(mode=0o755)
        os.chmod(runtime, 0o755)
    info = runtime.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_gid != 0 or stat.S_IMODE(info.st_mode) != 0o755:
        raise Blocked("unsafe_ssh_runtime")
    command(["/usr/sbin/sshd", "-t"])
    host["sshd"] = {"ok": True, "stdout": ""}


def install(request):
    network = validate_request(request)
    probe = module("host-probe")
    host = probe.snapshot()
    host["probe_uid"] = os.geteuid()
    target = probe.target_fingerprint(request["droplet_id"], host["machine_hash"])
    if target != request["approved_target_sha256"]:
        raise Blocked("target_mismatch")
    if request["action"] == "install" and not host["sshd"]["ok"]:
        inactive_console_runtime(host, request)
    checks = probe.assess(host, str(network), request["droplet_id"])
    if not checks_accepted(checks, request, before_packages=True):
        raise Blocked("mutable_host_conditions_changed")
    verify_owner(host, request)
    existing_admin(host, request)
    admin = module("latchlane-admin")
    validate_request(request)
    ssh_startup()
    if request["action"] == "install":
        mkdir("/run/latchlane", 0o700)
    admin.secure("/run/latchlane", True)
    with admin.rollout_lock():
        return install_locked(request, network, probe, admin, target)


def ensure_forwarding(host, write):
    # Publish persistence even when the shared live setting is already one.
    write("/etc/sysctl.d/90-latchlane.conf", b"net.ipv4.ip_forward = 1\n", 0o644)
    if host["ip_forward"] == "0\n":
        command(["/usr/sbin/sysctl", "-p", "/etc/sysctl.d/90-latchlane.conf"])
    probe = module("host-probe")
    if not probe.forwarding_live_safe(probe.forwarding_facts(), ready=True):
        raise Blocked("live_forwarding_not_ready")


@contextmanager
def isolation_phase(writer):
    """Direct and CLI installs share failure quiescence for this publication only."""
    try:
        yield
    except (Blocked, AdminRejected, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        if writer.isolation_mutated:
            try:
                command(["/usr/bin/systemctl", "stop", "wg-quick@wg0.service"], check=False)
            except (OSError, subprocess.SubprocessError):
                pass
        raise


def install_locked(request, network, probe, admin, target):
    host = probe.snapshot()
    host["probe_uid"] = os.geteuid()
    if probe.target_fingerprint(request["droplet_id"], host["machine_hash"]) != target:
        raise Blocked("target_mismatch")
    checks = probe.assess(host, str(network), request["droplet_id"])
    if not checks_accepted(checks, request, before_packages=True):
        raise Blocked("mutable_host_conditions_changed")
    verify_owner(host, request)
    existing_admin(host, request)
    validate_request(request)
    policy = json.dumps({"interface": "wg0", "overlay_cidr": str(network), "port": 51820}, sort_keys=True, separators=(",", ":")).encode()
    existing_policy = Path("/etc/latchlane/hub.json")
    if existing_policy.exists() and json.loads(admin.read(str(existing_policy))) != json.loads(policy):
        raise Blocked("owner_policy_migration_required")
    ssh_startup()  # Known blockers precede packages and persistent mutation.
    if request["action"] == "harden":
        # Separate evidence is checked before packages, directories or recovery.
        hardening_contexts(request)
        verify_admin_privileges()
        journal_path = str(STATE / "install-journal.json")
        journal = json.loads(read_journal(admin, journal_path))
        if journal["target_sha256"] != target:
            raise Blocked("journal_target_mismatch")
        def persist_hardening():
            admin.atomic(journal_path, json.dumps(journal, sort_keys=True).encode())
        writer = OwnedFiles(admin, journal, persist_hardening)
        harden(request, writer)
        journal["pending"] = [p for p in journal["pending"] if p != "/etc/ssh/sshd_config.d/00-latchlane.conf"]
        persist_hardening()
        return {"installed": True, "ssh_hardening": "recheck_second_sessions"}
    if not checks["tools"]:
        if request["install_packages"] is not True:
            raise Blocked("packages_require_approval")
        command(["/usr/bin/apt-get", "install", "-y", "--no-upgrade", "--no-install-recommends", "wireguard-tools", "nftables"])
        host = probe.snapshot()
        host["probe_uid"] = os.geteuid()
        if not checks_accepted(probe.assess(host, str(network), request["droplet_id"]), request, before_packages=False):
            raise Blocked("package_prerequisites_failed")
    validate_request(request)
    if any(item.get("ifname") == "wg0" for item in json.loads(host["addresses"]["stdout"])) and not live_policy_matches(host):
        quiesce_owned(probe)
    validate_request(request)
    mkdir(STATE, 0o700)
    journal_path = str(STATE / "install-journal.json")
    journal = json.loads(read_journal(admin, journal_path)) if Path(journal_path).exists() else {"schema_version": 1, "original_ip_forward": host["ip_forward"].strip(), "files": {}, "target_sha256": target}
    if journal["target_sha256"] != target:
        raise Blocked("journal_target_mismatch")
    journal.setdefault("pending", [])
    def persist():
        admin.atomic(journal_path, json.dumps(journal, sort_keys=True).encode())
    def complete(paths):
        journal["pending"] = [path for path in journal["pending"] if path not in paths]
        persist()
    writer = OwnedFiles(admin, journal, persist)
    write = writer.write
    with isolation_phase(writer):
        # Record protected target/policy intent before creating any wg0 override.
        # Completed owned installs keep their profile; pending adoption is first-install only.
        if journal.get("wg_pending") is True or not (host.get("hub_policy") and host.get("table_owner")):
            journal["wg_pending"] = True
            journal["wg_policy"] = json.loads(policy)
        persist()
        for path, mode in (("/etc/latchlane", 0o700), ("/etc/wireguard", 0o700), ("/etc/latchlane-ssh", 0o755), ("/run/latchlane", 0o700), ("/usr/local/lib/latchlane", 0o700), (str(STATE), 0o700)):
            mkdir(path, mode)
        mkdir("/etc/systemd/system/wg-quick@wg0.service.d", 0o755)
        command(["/usr/sbin/visudo", "-c"])
        validate_request(request)
        if not host["admin"]["present"]:
            journal["account_pending"] = True
            persist()
            command(["/usr/sbin/useradd", "--create-home", "--user-group", "--shell", "/bin/bash", "--password", "!", "latchlane-admin"])
        assets = json.loads((HOST / "assets.json").read_text())
        policy_changed, unit_changed = False, False
        for asset in assets:
            raw = (HOST / asset["source"]).read_bytes().replace(b"@OVERLAY_CIDR@", str(network).encode()).replace(b"@OVERLAY_HUB@", str(network.network_address+1).encode())
            if asset["source"] == "sudoers-latchlane-admin":
                continue
            validate_request(request)
            changed = write(asset["path"], raw, int(asset["mode"], 8))
            policy_changed |= changed and asset["source"] in ("latchlane.nft.tmpl", "latchlane-policy")
            unit_changed |= changed and (asset["source"].endswith(".service") or asset["source"] == "wg0-policy.conf")
        command(["/usr/sbin/visudo", "-c"])
        publish_grants(request, write, Path("/etc/sudoers.d/90-cloud-init-users"), Path("/etc/sudoers.d/latchlane-admin"))
        command(["/usr/sbin/visudo", "-c"])
        verify_admin_privileges()
        validate_request(request)
        write(str(existing_policy), policy)
        write("/etc/latchlane-ssh/authorized_keys", (request["ssh_public_key"] + "\n").encode(), 0o644)
        # This ownership claim is published only after the fresh collision check above.
        write("/etc/latchlane/table-owner.json", policy)
        validate_request(request)
        activate_policy(host, journal, unit_changed, policy_changed, probe)
        validate_request(request)
        ensure_forwarding(host, write)
        journal["wg_pending"] = False
        persist()
        journal["account_pending"] = False
        complete([asset["path"] for asset in assets] + [str(existing_policy), "/etc/latchlane/table-owner.json", "/etc/latchlane-ssh/authorized_keys", "/etc/sysctl.d/90-latchlane.conf", "/etc/sudoers.d/90-cloud-init-users"])
    account_ssh = b"Match User latchlane-admin\n    AuthorizedKeysFile /etc/latchlane-ssh/authorized_keys\n    AuthorizedKeysCommand none\n    TrustedUserCAKeys none\n    AuthenticationMethods publickey\n    PubkeyAuthentication yes\nMatch all\n"
    # SSH-only failures must preserve an already healthy tunnel.
    ssh_path = Path("/etc/ssh/sshd_config.d/10-latchlane-admin.conf")
    ssh_startup()
    validate_request(request)
    def validate_account():
        settings = command(["/usr/sbin/sshd", "-T", "-C", ",".join(f"{k}={v}" for k, v in {**request["preflight"]["ssh_context"], "user": "latchlane-admin"}.items())]).stdout.decode().splitlines()
        if not admin_ssh_policy(settings):
            raise Blocked("admin_authorized_keys_policy_mismatch")
        conditional_authentication_safe("/etc/ssh/sshd_config", lambda name: public_read(name, admin), routine=True)
    publish_ssh(request, writer, ssh_path, account_ssh, validate_account)
    complete([str(ssh_path)])
    return {"installed": True, "ssh_hardening": "pending_fresh_admin_owner_and_two_site_deployments"}


def admin_ssh_policy(settings):
    return all(value in settings for value in (
        "authorizedkeysfile /etc/latchlane-ssh/authorized_keys", "authorizedkeyscommand none",
        "trustedusercakeys none", "authenticationmethods publickey", "pubkeyauthentication yes"))


def quiesce_owned(probe):
    command(["/usr/bin/systemctl", "stop", "wg-quick@wg0.service"])
    live = probe.snapshot()
    if not live.get("addresses", {}).get("ok") or any(item.get("ifname") == "wg0" for item in json.loads(live["addresses"]["stdout"])):
        raise Blocked("owned_interface_still_present")


def activate_policy(host, journal, unit_changed, policy_changed, probe):
    try:
        if unit_changed:
            command(["/usr/bin/systemctl", "daemon-reload"])
        current = probe.snapshot()
        if not module("host-probe").policy_recipe_safe(current, owned=True):
            raise Blocked("effective_policy_definition_mismatch")
        if not probe.wg_definition_safe(current.get("wg_definition", {}), owned=True):
            raise Blocked("effective_wg_definition_mismatch")
        if command(["/usr/bin/systemctl", "is-enabled", "latchlane-nft.service"], False).returncode:
            command(["/usr/bin/systemctl", "enable", "latchlane-nft.service"])
        if command(["/usr/bin/systemctl", "is-active", "latchlane-nft.service"], False).returncode:
            command(["/usr/bin/systemctl", "start", "latchlane-nft.service"])
        elif policy_changed or not live_policy_matches(host):
            command(["/usr/bin/systemctl", "reload", "latchlane-nft.service"])
        live = probe.snapshot()
        if not live.get("nft", {}).get("ok") or not module("latchlane-admin").policy_matches(json.loads(live["nft"]["stdout"]), json.loads(module("latchlane-admin").read("/etc/latchlane/hub.json"))):
            raise Blocked("live_policy_missing")
    except (Blocked, AdminRejected, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        try:
            command(["/usr/bin/systemctl", "stop", "wg-quick@wg0.service"], False)
        except (Blocked, OSError, subprocess.SubprocessError):
            pass
        raise


def dedicated_table(host):
    items = json.loads(host["nft"]["stdout"])["nftables"]
    return [item for item in items if any(isinstance(value, dict) and value.get("family") == "inet" and value.get("table", value.get("name")) == "latchlane" for value in item.values())]


def live_policy_matches(host):
    return bool(host.get("nft", {}).get("ok") and dedicated_table(host) and module("latchlane-admin").policy_matches(json.loads(host["nft"]["stdout"]), json.loads(module("latchlane-admin").read("/etc/latchlane/hub.json"))))


def main():
    os.umask(0o077)
    os.environ.clear()
    os.environ.update(ENV)
    try:
        if os.geteuid() != 0 or len(sys.argv) != 2:
            raise Blocked("owner_root_required")
        raw = module("input-validation").read_regular(sys.argv[1])
        if len(raw) > 65536:
            raise Blocked("request_too_large")
        result = install(json.loads(raw))
        print(json.dumps(result, sort_keys=True))
        return 0
    except (Blocked, AdminRejected, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        print('{"installed":false,"error":"installation_blocked","recovery":"inspect_protected_journal"}')
        return 1


if __name__ == "__main__":
    sys.exit(main())
