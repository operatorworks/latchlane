"""Owner-booted NoCloud guest acceptance; never provisions a VM or handles key bytes."""

import boot_support as boot
import hashlib
import json
import os
import shutil
import unittest
from boot_support import call, require_boot_policy, require_newhost_key_files
from pathlib import Path


@unittest.skipUnless(os.environ.get("LATCHLANE_NEWHOST_BOOT") == "1", "owner-booted disposable NoCloud guest only")
class NewHostBoot(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        marker = Path("/run/latchlane-disposable-vm")
        if (os.geteuid() != 0 or not marker.is_file() or marker.is_symlink()
                or marker.stat().st_uid != 0 or marker.stat().st_mode & 0o077
                or marker.read_text().strip() != "latchlane-disposable-vm-v1"):
            raise RuntimeError("explicit boot scenario requires protected disposable guest marker")
        call(["systemd-detect-virt", "--vm"])
        for tool in ("ssh", "cloud-init", "sudo", "systemctl", "nft"):
            if not shutil.which(tool):
                raise RuntimeError("missing boot fixture prerequisite")
        cls.expected = os.environ.get("LATCHLANE_BOOT_SSH_STATE")
        if cls.expected not in ("inactive", "active"):
            raise RuntimeError("select expected cold inactive or active boot scenario")
        cls.owner_key = os.environ["LATCHLANE_BOOT_OWNER_KEY"]
        cls.routine_key = os.environ["LATCHLANE_BOOT_ROUTINE_KEY"]
        cls.known_hosts = os.environ["LATCHLANE_BOOT_KNOWN_HOSTS"]
        for name in (cls.owner_key, cls.routine_key, cls.known_hosts):
            path = Path(name)
            if not path.is_absolute() or not path.is_file() or path.is_symlink() or path.stat().st_mode & 0o077:
                raise RuntimeError("external protected fixture credentials/host trust required")

    def ssh(self, user, key, command, check=True):
        return boot.ssh(self.known_hosts, user, key, command, check)

    def test_rendered_boot_and_separate_owner_repair(self):
        status = json.loads(call(["cloud-init", "status", "--format", "json"]).stdout)
        self.assertEqual(status.get("status"), "done")
        self.assertFalse(status.get("errors"))
        self.assertEqual(Path("/var/lib/latchlane-boot-ssh-state").read_text().strip(), self.expected)
        self.assertIn("DataSourceNoCloud", Path("/var/lib/cloud/instance/datasource").read_text())
        call(["systemctl", "is-active", "latchlane-nft.service"])
        call(["systemctl", "is-enabled", "latchlane-nft.service"])
        host = Path(__file__).resolve().parents[1]
        policy = json.loads(Path("/etc/latchlane/hub.json").read_bytes())
        import ipaddress
        network = ipaddress.ip_network(policy["overlay_cidr"])
        for asset in json.loads((host / "assets.json").read_bytes()):
            expected = (host / asset["source"]).read_bytes().replace(b"@OVERLAY_CIDR@", str(network).encode()).replace(b"@OVERLAY_HUB@", str(network.network_address + 1).encode())
            self.assertTrue(hashlib.sha256(expected).digest() == hashlib.sha256(Path(asset["path"]).read_bytes()).digest(), "boot asset differs from rendered source")
        self.ssh("latchlane-owner", self.owner_key, "sudo -n /usr/bin/true")
        require_boot_policy(self.ssh("latchlane-admin", self.routine_key, "sudo -n /usr/local/sbin/latchlane-admin status").stdout)
        self.assertNotEqual(self.ssh("latchlane-admin", self.routine_key, "sudo -n /usr/bin/true", False).returncode, 0)
        # The owner/provisioning public key must never authenticate the routine account.
        denied = self.ssh("latchlane-admin", self.owner_key, "/usr/bin/true", False)
        self.assertEqual(denied.returncode, 255)
        self.assertTrue(b"Permission denied (publickey)." in denied.stderr, "expected key authentication denial was not observed")
        denied = self.ssh("latchlane-owner", self.routine_key, "/usr/bin/true", False)
        self.assertEqual(denied.returncode, 255)
        self.assertIn(b"Permission denied (publickey).", denied.stderr)
        self.ssh("latchlane-owner", self.owner_key, "sudo -n /usr/bin/true")
        require_boot_policy(self.ssh("latchlane-admin", self.routine_key, "sudo -n /usr/local/sbin/latchlane-admin status").stdout)
        owner_public = call(["ssh-keygen", "-y", "-f", self.owner_key]).stdout.decode().strip()
        routine_public = call(["ssh-keygen", "-y", "-f", self.routine_key]).stdout.decode().strip()
        require_newhost_key_files(owner_public, routine_public)
        for credential in (self.owner_key, self.routine_key):
            denied = self.ssh("root", credential, "/usr/bin/true", False)
            self.assertEqual(denied.returncode, 255)
            self.assertIn(b"Permission denied (publickey).", denied.stderr)
        # Fresh positives bracket all denials; no connection/trust failure qualifies.
        self.ssh("latchlane-owner", self.owner_key, "sudo -n /usr/bin/true")
        require_boot_policy(self.ssh("latchlane-admin", self.routine_key, "sudo -n /usr/local/sbin/latchlane-admin status").stdout)
        wrapper = Path("/usr/local/sbin/latchlane-admin")
        wrapper.chmod(0o644)
        try:
            self.ssh("latchlane-owner", self.owner_key, "sudo -n /usr/bin/chmod 0755 /usr/local/sbin/latchlane-admin")
            require_boot_policy(self.ssh("latchlane-admin", self.routine_key, "sudo -n /usr/local/sbin/latchlane-admin status").stdout)
        finally:
            wrapper.chmod(0o755)
