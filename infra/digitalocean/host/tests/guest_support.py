"""Explicit guest prerequisites; functions run only when called by a gate or stubbed test."""

import importlib.util
import json
import subprocess
import unittest
from pathlib import Path


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), HOST / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
def call(argv, data=None, check=True):
    result = subprocess.run(argv, input=data, capture_output=True, timeout=180, check=False)
    if check and result.returncode:
        # Never include stdout, stderr, config, key, or command arguments in failures.
        raise AssertionError("guest fixture command failed")
    return result
def require_runner_provenance(installer):
    try:
        state = installer.command(["/usr/bin/systemctl", "show", "ssh.service", "--property=ActiveState", "--value"]).stdout.decode().strip()
        if state != "active":
            raise installer.Blocked("active_owner_ssh_required")
        installer.ssh_startup()
    except (installer.Blocked, OSError, ValueError, subprocess.SubprocessError):
        raise RuntimeError("launch this suite through the active stock owner SSH session with sudo; console ancestry is unsupported") from None
def require_classic_ipv4_drop(host):
    """Fixture evidence independent of the production compatibility classifier."""
    if not host["nft"]["ok"]:
        raise AssertionError("classic fixture ruleset unavailable")
    native = any(item.get("chain", {}).get("family") == "ip"
                 and item["chain"].get("hook") == "forward"
                 and item["chain"].get("policy") == "drop"
                 for item in json.loads(host["nft"]["stdout"])["nftables"])
    legacy = any(value["ok"] and ":FORWARD DROP " in value["stdout"]
                 for name, value in host["legacy"].items() if name == "tables")
    if not (native or legacy):
        raise AssertionError("classic fixture lacks independently observed IPv4 FORWARD DROP")

HOST = Path(__file__).resolve().parents[1]

def require_backend_case(backend, method):
    classic = backend == "iptables"
    if classic != (method == "test_00_classic_conflict_before_install"):
        raise unittest.SkipTest("separate fresh Docker matrix entry")


def ssh(known_hosts, private, name, command):
    return call(["ssh", "-F", "/dev/null", "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ControlPersist=no",
                 "-o", "IdentityAgent=none", "-o", "PreferredAuthentications=publickey", "-o", "PubkeyAuthentication=yes",
                 "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no", "-o", "GSSAPIAuthentication=no", "-o", "HostbasedAuthentication=no", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "IdentitiesOnly=yes", "-o", "UserKnownHostsFile=" + str(known_hosts), "-i", str(private), name + "@localhost", command])
