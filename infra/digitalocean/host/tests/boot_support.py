"""Explicit guest prerequisites; functions run only when called by a gate or stubbed test."""

import json
import pwd
import re
import subprocess
from pathlib import Path


def call(argv, check=True):
    result = subprocess.run(argv, capture_output=True, timeout=60, check=False)
    if check and result.returncode:
        raise AssertionError("new-host fixture command failed; inspect privately")
    return result
def require_boot_policy(raw):
    status = json.loads(raw)
    if (status.get("table_present") is not True or status.get("interface_present") is not False
            or status.get("rollout") != "unconfigured"):
        raise AssertionError("boot policy unhealthy or unexpected tunnel configuration")
def require_account_keys(owner, routine, owner_lines, admin_lines, root_lines):
    def active(lines):
        return [line.strip() for line in lines.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    def identity(line):
        fields = line.split()
        if len(fields) < 2 or fields[0] != "ssh-ed25519":
            raise AssertionError("unexpected public key options or material")
        return fields[:2]
    owner, routine = identity(owner), identity(routine)
    if ([identity(line) for line in active(admin_lines)] != [routine]
            or [identity(line) for line in active(owner_lines)] != [owner]):
        raise AssertionError("owner/admin public key material boundary failed")
    for line in active(root_lines):
        # cloud-init may retain a provisioning key with a disabling command.
        flag = r'(?:no-port-forwarding|no-agent-forwarding|no-X11-forwarding)'
        forced = r'command="(?:[^"\\\n]|\\[^\n])+"'
        key = re.fullmatch(r'(?:' + flag + r',)*' + forced + r'(?:,' + flag + r')*'
                           + r'\s+(\S+)\s+(\S+)(?:\s+.*)?', line)
        if not key or list(key.groups()) != owner or key[2] == routine[1]:
            raise AssertionError("root contains unforced or unexpected public key material")
def require_newhost_key_files(owner, routine):
    # cloud-init users write role homes; the dedicated /etc key is existing-only.
    def keys(name):
        return Path(pwd.getpwnam(name).pw_dir) / ".ssh/authorized_keys"
    root_keys = keys("root")
    require_account_keys(owner, routine, keys("latchlane-owner").read_text(),
                         keys("latchlane-admin").read_text(),
                         root_keys.read_text() if root_keys.exists() else "")

HOST = Path(__file__).resolve().parents[1]

def ssh(known_hosts, user, key, command, check=True):
    return call(["ssh", "-F", "/dev/null", "-o", "IdentityAgent=none", "-o", "BatchMode=yes", "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ControlPersist=no",
                 "-o", "PreferredAuthentications=publickey", "-o", "PubkeyAuthentication=yes",
                 "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
                 "-o", "GSSAPIAuthentication=no", "-o", "HostbasedAuthentication=no", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes",
                 "-o", "UserKnownHostsFile=" + known_hosts, "-i", key, user + "@localhost", command], check)
