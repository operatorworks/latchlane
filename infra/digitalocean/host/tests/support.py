"""Offline fixture factories and loaders. No test classes or host collection."""

import base64
import datetime
import hashlib
import http.client
import io
import importlib.util
import json
import os
import re
import shutil
import tempfile
from contextlib import ExitStack, contextmanager, nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


HOST = Path(__file__).resolve().parents[1]
ROOT = HOST.parents[2]

def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), HOST / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

preflight = load("preflight")
installer = load("install-host")
probe = installer.module("host-probe")
admin = installer.module("latchlane-admin")
POLICY = {"overlay_cidr": "10.77.0.0/24", "interface": "wg0", "port": 51820}
original_rollout_lock = admin.rollout_lock

def fixture(count=2):
    private = base64.b64encode(bytes(range(1, 33))).decode()
    text = f"[Interface]\nPrivateKey = {private}\nAddress = 10.77.0.1/24\nListenPort = 51820\n"
    for index in range(count):
        public = base64.b64encode(bytes([index + 2]) * 32).decode()
        text += f"\n[Peer]\nPublicKey = {public}\nAllowedIPs = 10.77.0.{index + 2}/32\n"
    return text.encode()


def rule(ports="51820", addresses=None):
    return {"protocol": "udp", "ports": ports, "sources": {"addresses": addresses if addresses is not None else [str(preflight.ANY_IPV4)]}}


def terraform_values():
    return {"root_module": {"resources": [{"address": "data.digitalocean_droplet.existing[0]",
            "mode": "data", "type": "digitalocean_droplet", "name": "existing",
            "values": {"id": "12345"}}]},
            "outputs": {name: {"type": "string", "value": value} for name, value in {
                "droplet_id": "12345", "firewall_id": "", "hub_public_ipv4": "192.0.2.1",
                "hub_endpoint": "192.0.2.1:51820", "overlay_hub_address": "10.77.0.1"}.items()}}


def owned_policy(host):
    fields = {"FragmentPath": probe.POLICY_UNIT, "DropInPaths": "", "Names": "latchlane-nft.service",
              "Type": "oneshot", "RemainAfterExit": "yes", "NeedDaemonReload": "no"}
    for name, verb in (("ExecStart", "load"), ("ExecReload", "load"), ("ExecStop", "stop")):
        fields[name] = "{ path=/usr/local/sbin/latchlane-policy ; argv[]=/usr/local/sbin/latchlane-policy " + verb + " ; ignore_errors=no ; pid=0 ; code=(null) ; status=0/0 }"
    host["policy_unit"] = {"ok": True, "stdout": "LoadState=loaded\nActiveState=active\nUnitFileState=enabled\n"}
    host["policy_recipe"] = {"paths": [probe.POLICY_UNIT], "dropins_present": False,
        "unit_sha256": hashlib.sha256((HOST / "latchlane-nft.service").read_bytes()).hexdigest(),
        "helper_sha256": hashlib.sha256((HOST / "latchlane-policy").read_bytes()).hexdigest(),
        "definition": {"ok": True, "stdout": "".join(k + "=" + v + "\n" for k, v in fields.items())}}
    return host


def match(left, right, op="=="):
    return {"match": {"left": left, "op": op, "right": right}}


def policy(hook, expressions):
    return [{"chain": {"family": "ip", "table": "fixture", "name": "base", "hook": hook}},
            {"rule": {"family": "ip", "table": "fixture", "chain": "base", "expr": expressions}}]


def markdown_block(path, marker=None):
    blocks = re.findall(r'```sh\n(.*?)\n```', (ROOT / path).read_text(), re.S)
    if marker is None:
        return blocks[0]
    matches = [body for body in blocks if marker in body]
    if len(matches) != 1:
        raise AssertionError('expected exactly one documented shell block')
    return matches[0]


def wg_definition_fixture(owned=False):
    fields = {"FragmentPath": "/usr/lib/systemd/system/wg-quick@.service",
              "DropInPaths": probe.WG_DROPIN if owned else "", "Type": "oneshot",
              "RemainAfterExit": "yes", "NeedDaemonReload": "no"}
    fields.update({key: "" for key in ("Environment", "EnvironmentFiles", "ExecStartPre", "ExecStartPost", "ExecStopPost", "ExecReload", "Requires", "BindsTo", "After")})
    fields["Environment"] = "WG_ENDPOINT_RESOLUTION_RETRIES=infinity"
    if owned:
        fields.update({key: "latchlane-nft.service" for key in ("Requires", "BindsTo", "After")})
        commands = {key: "/usr/bin/python3 -I /usr/local/lib/latchlane/latchlane-admin.py " + verb
                    for key, verb in (("ExecStart", "--activate"), ("ExecStop", "--stop"), ("ExecStopPost", "--cleanup"))}
    else:
        commands = {"ExecStart": "/usr/bin/wg-quick up wg0", "ExecStop": "/usr/bin/wg-quick down wg0"}
    for key, argv in commands.items():
        fields[key] = "{ path=" + argv.split()[0] + " ; argv[]=" + argv + " ; ignore_errors=no ; pid=0 ; status=0/0 }"
    return {"ok": True, "stdout": "".join(key + "=" + value + "\n" for key, value in fields.items()),
            "dropin_sha256": probe.reviewed_asset_hash(probe.WG_DROPIN) if owned else None}


def host_fixture():
    ok = lambda text="": {"ok": True, "stdout": text}
    off = {"ok": True, "stdout": "LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\n"}
    return {"probe_uid": 0, "os_release": 'ID=ubuntu\nVERSION_ID="24.04"\n', "architecture": "aarch64", "droplet_id": "12345", "wireguard_kernel": True,
            "tools": {"wg": True}, "before": {"modules": "wireguard 1 0\n", "tables": "", "tables6": "", "legacy_status": {"tables": "read", "tables6": "read"}},
            "after": {"modules": "wireguard 1 2\n", "tables": "", "tables6": "", "legacy_status": {"tables": "read", "tables6": "read"}}, "ip_forward": "1\n", "forwarding_live": {"default": "1\n", "wg0": None}, "links": ok("[]"), "rp_filter": {"all": "2\n", "default": "2\n"},
            "policy_unit": ok("LoadState=not-found\nActiveState=inactive\nUnitFileState=\n"),
            "policy_recipe": {"paths": [], "dropins_present": False, "unit_sha256": None, "helper_sha256": None, "definition": ok("FragmentPath=\nDropInPaths=\n")},
            "sysctl_sources": {}, "wg_pending_disk": {"safe": True, "dropin_sha256": None}, "wg_metadata": {"profile": False, "override": False}, "wg_unit": off, "wg_definition": wg_definition_fixture(), "global_nft": off, "ufw": off, "firewalld": off, "rules4": ok(json.dumps([{"priority": priority, "src": "all", "table": table} for priority, table in ((0, "local"), (32766, "main"), (32767, "default"))])), "routes": ok('[{"dst":"default","dev":"eth0"}]'), "addresses": ok('[]'),
            "ssh_startup": ok("FragmentPath=/usr/lib/systemd/system/ssh.service\nDropInPaths=\nEnvironment=\nEnvironmentFiles=/etc/default/ssh (ignore_errors=yes)\nExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D $SSHD_OPTS ; }\nActiveState=inactive\nMainPID=0\n"), "ssh_defaults": "SSHD_OPTS=\n",
            "listeners": ok(), "nft": ok('{"nftables":[]}'), "legacy": {}, "docker_service": off, "admin": {"present": False}, "sshd": ok()}


def request_fixture():
    cases = json.loads((HOST.parent / "testdata/input-cases.json").read_text())
    public = {**cases["parity_no_alerts"], **cases["parity_existing"]}
    policy = {"overlay_cidr": public["overlay_cidr"], "ssh_public_key": public["ssh_public_key"]}
    report = {"schema_version": 1, "owner_identity": {"user": "fixture-owner", "uid": 1002}, "ssh_context": {"user": "fixture-owner", "host": "fixture", "addr": "192.0.2.1", "laddr": "192.0.2.2", "lport": "22"}, "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
              "source_sha256": installer.source_digest(), "inputs_sha256": "1"*64, "target_sha256": "2"*64,
              "policy_sha256": probe.policy_fingerprint(policy["overlay_cidr"], policy["ssh_public_key"]),
              "checks": dict.fromkeys(installer.REQUIRED, True), "passed": True}
    return {"schema_version": 1, "action": "install", "preflight": report, "approved_source_sha256": report["source_sha256"],
            "approved_inputs_sha256": report["inputs_sha256"], "approved_target_sha256": report["target_sha256"],
            "droplet_id": "12345", **policy, "install_packages": False, "restrict_admin": True, "hardening_evidence": None}


def hardening_evidence():
    request = request_fixture()
    request["hardening_evidence"] = {
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "owner_nonroot_key_login": True, "admin_fresh_key_login": True,
        "site_deployments": [True, True], "owner_user": "fixture-owner",
        "site_users": ["fixture-site-a", "fixture-site-b"],
        **{name + "_sha256": request["approved_" + name + "_sha256"] for name in ("source", "inputs", "target")},
        "match_contexts": [{"user": name, "host": "fixture", "addr": "192.0.2.1", "laddr": "192.0.2.2", "lport": "22"} for name in ("fixture-owner", "latchlane-admin", "fixture-site-a", "fixture-site-b")],
    }
    return request


def activation_model(stack, directory, count=1):
    stack.enter_context(patch.object(admin, "forwarding_ready"))
    config, rollout = Path(directory) / "wg0.conf", Path(directory) / "rollout.json"
    config.write_bytes(fixture(count))
    for name, value in (("CONFIG", str(config)), ("ROLLOUT", str(rollout))):
        stack.enter_context(patch.object(admin, name, value))
    stack.enter_context(patch.object(admin, "secure"))
    stack.enter_context(patch.object(admin, "require_live_owner"))
    stack.enter_context(patch.object(admin, "validate_kernel"))
    stack.enter_context(patch.object(admin, "rollout_lock", side_effect=nullcontext))
    stack.enter_context(patch.object(admin, "table_present", return_value=True))
    return config, rollout


@contextmanager
def process_state():
    environment = os.environ.copy()
    mask = os.umask(0o077)
    os.umask(mask)
    try:
        yield
    finally:
        os.environ.clear()
        os.environ.update(environment)
        os.umask(mask)


def isolated_main(module):
    with process_state():
        return module.main()


def terraform_tool():
    return shutil.which("terraform")


@contextmanager
def scratch_ssh_writer(atomic=None, previous=None, previous_mode=0o644):
    """Exercise OwnedFiles with fixed SSH destinations backed only by scratch IO."""
    paths = {"/etc/ssh/sshd_config.d/00-latchlane.conf", "/etc/ssh/sshd_config.d/10-latchlane-admin.conf"}
    real_read, real_exists, real_lexists, real_lstat = installer.public_read, Path.exists, os.path.lexists, Path.lstat
    with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
        root = Path(directory)
        mapped = {name: root / Path(name).name for name in paths}
        if previous is not None:
            for path in mapped.values():
                path.write_bytes(previous)
                path.chmod(previous_mode)
        def scratch_exists(path):
            try:
                os.stat(path, follow_symlinks=False)
                return True
            except FileNotFoundError:
                return False
        def read(name, admin, *args):
            return mapped[str(name)].read_bytes() if str(name) in paths else real_read(name, admin, *args)
        def publish(name, raw, mode=0o600, **kwargs):
            if atomic is not None:
                atomic(name, raw, mode)
            path = mapped[name]
            path.write_bytes(raw)
            path.chmod(mode)
        def metadata(path):
            info = os.stat(mapped[str(path)], follow_symlinks=False) if str(path) in paths else real_lstat(path)
            return SimpleNamespace(st_uid=0, st_mode=info.st_mode, st_nlink=info.st_nlink)
        fake_admin = SimpleNamespace(secure=lambda *a: None, atomic=publish)
        writer = installer.OwnedFiles(fake_admin, {"files": {}, "pending": [], "target_sha256": "1" * 64}, lambda: None)
        stack.enter_context(patch.object(installer, "mkdir"))
        stack.enter_context(patch.object(installer, "public_read", side_effect=read))
        stack.enter_context(patch.object(Path, "exists", lambda p: scratch_exists(mapped[str(p)]) if str(p) in paths else real_exists(p)))
        stack.enter_context(patch.object(os.path, "lexists", lambda p: scratch_exists(mapped[str(p)]) if str(p) in paths else real_lexists(p)))
        stack.enter_context(patch.object(Path, "lstat", metadata))
        yield writer

def root_metadata(info, mode=None):
    fields = {name: getattr(info, name) for name in dir(info) if name.startswith("st_")}
    return SimpleNamespace(**{**fields, "st_uid": 0, "st_mode": info.st_mode if mode is None else mode})

def inert_ufw_fixture():
    host = host_fixture()
    host['ufw'] = {'ok': True, 'stdout': 'LoadState=loaded\nActiveState=active\nUnitFileState=enabled\n'}
    host['ufw_recipe'] = {
        'definition': {'ok': True, 'stdout': 'FragmentPath=/lib/systemd/system/ufw.service\nDropInPaths=\nType=oneshot\nRemainAfterExit=yes\nNeedDaemonReload=no\nEnvironment=\nExecStart={ path=/lib/ufw/ufw-init ; argv[]=/lib/ufw/ufw-init start quiet ; ignore_errors=no ; pid=0 ; code=(null) ; status=0/0 }\n'},
        'version': {'ok': True, 'stdout': '0.36.2-6\n'},
        'verify': {'ok': True, 'stdout': ''}, 'config': '# configuration\nENABLED=no\nLOGLEVEL=low\n'}
    return host


def pending_host_fixture():
    host = host_fixture()
    host['machine_hash'] = 'fixture'
    policy = {'overlay_cidr': '10.77.0.0/24', 'interface': 'wg0', 'port': 51820}
    host['install_journal'] = {'data': {'schema_version': 1, 'wg_pending': True, 'wg_policy': policy,
        'target_sha256': hashlib.sha256(b'12345:fixture').hexdigest()}}
    host['wg_pending_disk'] = {'safe': True, 'dropin_sha256': None}
    return host, policy


def http_response(status=200, headers=b"Content-Length: 0\r\n", body=b""):
    class FakeSocket:
        def makefile(self, mode):
            return io.BytesIO(b"HTTP/1.1 " + str(status).encode() + b" Fixture\r\n" + headers + b"\r\n" + body)
    response = http.client.HTTPResponse(FakeSocket())
    response.begin()
    return response
