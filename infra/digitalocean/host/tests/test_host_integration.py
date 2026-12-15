"""Destructive guest tests: only an explicitly marked, disposable systemd VM."""

import datetime
import guest_support as guest
import ipaddress
import json
import os
import pwd
import re
import shutil
import tempfile
import unittest
import urllib.request
from guest_support import call, load, require_classic_ipv4_drop, require_runner_provenance
from pathlib import Path
from unittest.mock import patch


HOST = Path(__file__).resolve().parents[1]
ENABLED = os.environ.get("LATCHLANE_HOST_INTEGRATION") == "1"


@unittest.skipUnless(ENABLED, "requires an approved disposable privileged VM")
class HostIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        marker = Path("/run/latchlane-disposable-vm")
        if os.geteuid() != 0 or not marker.is_file() or marker.is_symlink() or marker.stat().st_uid != 0 or marker.stat().st_mode & 0o077 or marker.read_text().strip() != "latchlane-disposable-vm-v1":
            raise RuntimeError("explicit integration requires root and the owner-created disposable VM marker")
        if call(["systemd-detect-virt", "--vm"], check=False).returncode:
            raise RuntimeError("requires a virtual machine, not this host or a container")
        for tool in ("ip", "wg", "wg-quick", "nft", "sudo", "sshd", "ssh", "ssh-keygen", "visudo", "docker", "curl"):
            if not shutil.which(tool):
                raise RuntimeError("missing disposable VM prerequisite")
        if os.environ.get("LATCHLANE_DOCKER_BACKEND") not in ("iptables", "nftables"):
            raise RuntimeError("select the approved guest Docker backend matrix entry")
        if call(["systemctl", "is-active", "docker.service"], check=False).returncode == 0:
            raise RuntimeError("start with Docker installed but stopped; the suite activates it later")
        try:
            pwd.getpwnam("latchlane-admin")
        except KeyError:
            pass
        else:
            raise RuntimeError("first-install fixture requires a fresh guest without latchlane-admin")
        # A separate child SSH probe cannot establish the runner's provenance.
        require_runner_provenance(load("install-host"))
        cls.tmp = tempfile.TemporaryDirectory(prefix="latchlane-vm-")
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.directory = Path(cls.tmp.name)
        cls.probe = load("host-probe")
        cls.installer = load("install-host")
        cls.original_module = cls.installer.module
        cls.metadata_patch = patch.object(cls.probe, "identity", return_value="12345")
        cls.metadata_patch.start()
        cls.addClassCleanup(cls.metadata_patch.stop)
        cls.module_patch = patch.object(cls.installer, "module", side_effect=lambda name: cls.probe if name == "host-probe" else cls.original_module(name))
        cls.module_patch.start()
        cls.addClassCleanup(cls.module_patch.stop)
        cls.keys = {}
        cls.known_hosts = cls.directory / "known_hosts"
        cls.known_hosts.write_bytes(b"localhost " + Path("/etc/ssh/ssh_host_ed25519_key.pub").read_bytes())
        for name in ("latchlane-test-owner", "latchlane-test-site-a", "latchlane-test-site-b"):
            cls.create_identity(name)
        cls.admin_key = cls.directory / "routine"
        call(["ssh-keygen", "-q", "-t", "ed25519", "-C", "", "-N", "", "-f", str(cls.admin_key)])
        cls.public = cls.admin_key.with_suffix(".pub").read_text().strip()
        owner_sudo = Path("/etc/sudoers.d/latchlane-test-owner")
        if owner_sudo.exists():
            raise RuntimeError("test owner grant already exists")
        owner_sudo.write_text("latchlane-test-owner ALL=(ALL) NOPASSWD:ALL\n")
        owner_sudo.chmod(0o440)
        call(["visudo", "-c"])
        cls.ssh("latchlane-test-owner", "sudo -n /usr/bin/true")
        before = cls.probe.snapshot()
        before["probe_uid"] = 0
        if not all(cls.probe.assess(before, "10.77.0.0/24", "12345").values()):
            raise RuntimeError("guest is not compatible before installation; inspect privately")
        call(["nft", "add", "table", "inet", "latchlane_vm_sentinel"])
        cls.foreign_wg_tables = {}
        for family in ("ip", "ip6"):
            call(["nft", "add", "table", family, "wg-quick-wg0"])
            cls.foreign_wg_tables[family] = call(["nft", "-s", "-j", "list", "table", family, "wg-quick-wg0"]).stdout
        cls.sentinel = call(["nft", "-s", "-j", "list", "table", "inet", "latchlane_vm_sentinel"]).stdout

    @classmethod
    def create_identity(cls, name):
        try:
            pwd.getpwnam(name)
        except KeyError:
            call(["useradd", "--create-home", "--user-group", "--shell", "/bin/bash", "--password", "!", name])
        else:
            raise RuntimeError("fixture account already exists")
        private = cls.directory / name
        call(["ssh-keygen", "-q", "-t", "ed25519", "-C", "", "-N", "", "-f", str(private)])
        cls.keys[name] = private
        account = pwd.getpwnam(name)
        directory = Path(account.pw_dir) / ".ssh"
        directory.mkdir(mode=0o700)
        os.chown(directory, account.pw_uid, account.pw_gid)
        target = directory / "authorized_keys"
        target.write_bytes(private.with_suffix(".pub").read_bytes())
        target.chmod(0o600)
        os.chown(target, account.pw_uid, account.pw_gid)

    @classmethod
    def ssh(cls, name, command):
        private = cls.admin_key if name == "latchlane-admin" else cls.keys[name]
        return guest.ssh(cls.known_hosts, private, name, command)

    @classmethod
    def request(cls, action="install", evidence=None):
        host = cls.probe.snapshot()
        policy = {"overlay_cidr": "10.77.0.0/24", "ssh_public_key": cls.public}
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        report = {"schema_version": 1, "timestamp": now, "owner_identity": {"user": "latchlane-test-owner", "uid": pwd.getpwnam("latchlane-test-owner").pw_uid}, "ssh_context": {"user": "latchlane-test-owner", "host": "localhost", "addr": str(ipaddress.IPv4Address(0x7f000001)), "laddr": str(ipaddress.IPv4Address(0x7f000001)), "lport": "22"}, "checks": dict.fromkeys(cls.installer.REQUIRED, True), "passed": True,
                  "source_sha256": cls.installer.source_digest(), "inputs_sha256": "1" * 64,
                  "target_sha256": cls.probe.target_fingerprint("12345", host["machine_hash"]),
                  "policy_sha256": cls.probe.policy_fingerprint(policy["overlay_cidr"], policy["ssh_public_key"])}
        return {"schema_version": 1, "action": action, "preflight": report,
                **{"approved_" + name + "_sha256": report[name + "_sha256"] for name in ("source", "inputs", "target")},
                "droplet_id": "12345", **policy, "install_packages": False, "restrict_admin": action == "install", "hardening_evidence": evidence}

    @staticmethod
    def wrapper(verb, data=None, check=True):
        return call(["sudo", "-u", "latchlane-admin", "--", "sudo", "-n", "/usr/local/sbin/latchlane-admin", verb], data, check)

    def setUp(self):
        guest.require_backend_case(os.environ["LATCHLANE_DOCKER_BACKEND"], self._testMethodName)

    def test_00_classic_conflict_before_install(self):
        # Docker sets DROP when it enables forwarding: start it before any install.
        self.assertEqual(Path("/proc/sys/net/ipv4/ip_forward").read_text(), "0\n",
                         "classic fixture requires owner-prepared forwarding initially disabled")
        call(["systemctl", "start", "docker.service"])
        actual = call(["docker", "info", "--format", "{{json .FirewallBackend}}"])
        self.assertEqual(self.probe.docker_backend(actual.stdout), "iptables")
        before = self.probe.snapshot()
        before["probe_uid"] = 0
        require_classic_ipv4_drop(before)
        checks = self.probe.assess(before, "10.77.0.0/24", "12345")
        self.assertFalse(checks["foreign_policy"])
        self.assertTrue(all(value for name, value in checks.items() if name != "foreign_policy"),
                        "unrelated rejection cannot establish the Docker conflict")
        # Snapshot fixed installer destinations as well as both foreign inventories.
        paths = [Path(asset["path"]) for asset in json.loads((HOST / "assets.json").read_text())]
        paths += [Path("/etc/latchlane/hub.json"), Path("/etc/latchlane/table-owner.json"),
                  Path("/var/lib/latchlane/install-journal.json"), Path("/etc/sysctl.d/90-latchlane.conf")]
        files = {str(path): path.read_bytes() if path.is_file() else None for path in paths}
        with self.assertRaisesRegex(self.installer.Blocked, "mutable_host_conditions_changed"):
            self.installer.install(self.request())
        after = self.probe.snapshot()
        self.assertEqual(self.probe.normalized(json.loads(before["nft"]["stdout"])),
                         self.probe.normalized(json.loads(after["nft"]["stdout"])))
        def legacy_policy(host):
            return {name: (value["ok"], re.sub(r"\[[0-9]+:[0-9]+\]", "[0:0]", "\n".join(
                        line for line in value["stdout"].splitlines() if not line.startswith("#"))))
                    for name, value in host["legacy"].items()}
        self.assertEqual(legacy_policy(before), legacy_policy(after))
        self.assertEqual(files, {str(path): path.read_bytes() if path.is_file() else None for path in paths})
        with self.assertRaises(KeyError):
            pwd.getpwnam("latchlane-admin")
        self.assertEqual(self.sentinel, call(["nft", "-s", "-j", "list", "table", "inet", "latchlane_vm_sentinel"]).stdout)

    def test_native_lifecycle(self):
        """One fresh VM lifecycle; later phases consume the earlier owned state."""
        self.phase_01_first_install_and_idempotency()
        self.phase_02_config_lifecycle_and_revocation()
        self.phase_03_effective_sudo_denials()
        self.phase_04_policy_reload_failure_stops_tunnel()
        self.phase_05_hardening_second_sessions_and_owner_repair()
        self.phase_06_actual_docker_backend_and_foreign_policy()

    def phase_01_first_install_and_idempotency(self):
        call(["nft", "add", "table", "inet", "latchlane"])
        with self.assertRaises(self.installer.Blocked):
            self.installer.install(self.request())
        with self.assertRaises(KeyError):
            pwd.getpwnam("latchlane-admin")
        call(["nft", "delete", "table", "inet", "latchlane"])
        self.installer.install(self.request())
        assets = json.loads((HOST / "assets.json").read_text())
        paths = [Path(a["path"]) for a in assets] + [Path("/etc/latchlane/hub.json")]
        before = {str(p): (p.read_bytes(), p.stat().st_mtime_ns) for p in paths}
        self.installer.install(self.request())
        self.assertEqual(before, {str(p): (p.read_bytes(), p.stat().st_mtime_ns) for p in paths})
        self.assertEqual(self.sentinel, call(["nft", "-s", "-j", "list", "table", "inet", "latchlane_vm_sentinel"]).stdout)
        self.ssh("latchlane-admin", "sudo -n /usr/local/sbin/latchlane-admin status")
        self.ssh("latchlane-test-owner", "sudo -n /usr/bin/true")
        for path in ("/etc/latchlane", "/etc/wireguard", "/usr/local/lib/latchlane", "/run/latchlane"):
            self.assertEqual(Path(path).stat().st_mode & 0o777, 0o700)
            self.assertEqual(Path(path).stat().st_uid, 0)
        self.assertEqual(Path("/etc/latchlane-ssh").stat().st_mode & 0o777, 0o755)
        key = Path("/etc/latchlane-ssh/authorized_keys")
        self.assertEqual(key.stat().st_mode & 0o777, 0o644)
        self.assertEqual(key.stat().st_uid, 0)
        self.assertTrue(self.probe.admin_key_access())
        first = self.probe.snapshot()
        second = self.probe.snapshot()
        self.assertEqual(sorted(x.split()[0] for x in first["before"]["modules"].splitlines()), sorted(x.split()[0] for x in second["after"]["modules"].splitlines()))
        self.assertEqual(first["before"]["tables"], second["after"]["tables"])

    def phase_02_config_lifecycle_and_revocation(self):
        private = call(["wg", "genkey"]).stdout.strip()
        self.__class__.hub_private = private
        public = call(["wg", "pubkey"], call(["wg", "genkey"]).stdout).stdout.strip()
        config = b"[Interface]\nPrivateKey = " + private + b"\nAddress = 10.77.0.1/24\nListenPort = 51820\n"
        with_peer = config + b"\n[Peer]\nPublicKey = " + public + b"\nAllowedIPs = 10.77.0.2/32\n"
        self.wrapper("install", with_peer)
        self.wrapper("enable")
        self.wrapper("start")

        # An active oneshot does not notice deletion of its live table.
        call(["nft", "delete", "table", "inet", "latchlane"])
        self.installer.install(self.request())
        call(["nft", "list", "table", "inet", "latchlane"])
        self.wrapper("start")
        self.assertTrue(json.loads(self.wrapper("status").stdout)["interface_present"])
        # An active oneshot is insufficient when the kernel device is gone.
        call(["ip", "link", "delete", "wg0"])
        status = json.loads(self.wrapper("status").stdout)
        self.assertTrue(status["active"])
        self.assertFalse(status["interface_present"])
        self.assertEqual(status["rollout"], "rollout_pending")
        self.wrapper("stop")
        self.assert_foreign_wg_tables()
        self.wrapper("start")
        old = Path("/etc/wireguard/wg0.conf").read_bytes()
        self.assertNotEqual(self.wrapper("install", with_peer + b"PostUp = forbidden\n", False).returncode, 0)
        self.assertTrue(Path("/etc/wireguard/wg0.conf").read_bytes() == old, "private profile changed")
        self.wrapper("install", config)
        self.assert_foreign_wg_tables()
        self.wrapper("start")
        self.wrapper("restart")
        self.assert_foreign_wg_tables()
        self.assertEqual(call(["wg", "show", "wg0", "peers"]).stdout, b"")
        self.assertTrue(Path("/etc/wireguard/wg0.conf").read_bytes() == config, "private profile differs")

    def assert_foreign_wg_tables(self):
        for family, expected in self.foreign_wg_tables.items():
            self.assertEqual(expected, call(["nft", "-s", "-j", "list", "table", family, "wg-quick-wg0"]).stdout)

    def phase_03_effective_sudo_denials(self):
        for args in (["true"], ["/bin/sh"], ["/usr/bin/wg", "showconf", "wg0"], ["/usr/sbin/nft", "list", "ruleset"], ["/usr/bin/systemctl", "restart", "ssh.service"], ["/usr/local/sbin/latchlane-admin", "install", "unexpected"]):
            result = call(["sudo", "-u", "latchlane-admin", "--", "sudo", "-n", *args], check=False)
            self.assertNotEqual(result.returncode, 0)

    def phase_04_policy_reload_failure_stops_tunnel(self):
        path = Path("/etc/latchlane/latchlane.nft")
        original = path.read_bytes()
        try:
            path.write_bytes(b"invalid nft grammar\n")
            result = call(["systemctl", "reload", "latchlane-nft.service"], check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(Path("/sys/class/net/wg0").exists())
        finally:
            path.write_bytes(original)
            call(["systemctl", "reload", "latchlane-nft.service"])
        self.wrapper("start")

    def phase_05_hardening_second_sessions_and_owner_repair(self):
        # Two actual independent non-root fixture deployment identities, not mere key-file checks.
        for name in ("latchlane-test-site-a", "latchlane-test-site-b"):
            self.ssh(name, "umask 077; touch .latchlane-test-deployment; test -f .latchlane-test-deployment")
        self.ssh("latchlane-admin", "sudo -n /usr/local/sbin/latchlane-admin status")
        self.ssh("latchlane-test-owner", "sudo -n /usr/bin/true")
        request = self.request("harden")
        evidence = {"timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(), "owner_nonroot_key_login": True,
                    "admin_fresh_key_login": True, "site_deployments": [True, True],
                    "owner_user": "latchlane-test-owner", "site_users": ["latchlane-test-site-a", "latchlane-test-site-b"],
                    **{name + "_sha256": request["approved_" + name + "_sha256"] for name in ("source", "inputs", "target")},
                    "match_contexts": [{"user": name, "host": "localhost", "addr": str(ipaddress.IPv4Address(0x7f000001)), "laddr": str(ipaddress.IPv4Address(0x7f000001)), "lport": "22"} for name in ("latchlane-test-owner", "latchlane-admin", "latchlane-test-site-a", "latchlane-test-site-b")]}
        request["hardening_evidence"] = evidence
        self.installer.install(request)
        for name in ("latchlane-test-owner", "latchlane-test-site-a", "latchlane-test-site-b"):
            self.ssh(name, "/usr/bin/true")
        Path("/usr/local/sbin/latchlane-admin").chmod(0o644)
        self.ssh("latchlane-test-owner", "sudo -n /usr/bin/chmod 0755 /usr/local/sbin/latchlane-admin")
        self.ssh("latchlane-admin", "sudo -n /usr/local/sbin/latchlane-admin status")
        self.assertEqual(call(["systemctl", "is-enabled", "latchlane-nft.service"]).stdout.strip(), b"enabled")
        self.assertEqual(call(["systemctl", "is-enabled", "wg-quick@wg0.service"]).stdout.strip(), b"enabled")
        dependencies = call(["systemctl", "show", "wg-quick@wg0.service", "-p", "After", "-p", "BindsTo"]).stdout
        self.assertIn(b"latchlane-nft.service", dependencies)

    def relay_with_docker(self, container):
        """Relay in the guest's root namespace, traversing its real Docker backend."""
        hub_public = call(["wg", "pubkey"], self.hub_private + b"\n").stdout.strip()
        peers = []
        created = []
        header = b"[Interface]\nPrivateKey = " + self.hub_private + b"\nAddress = 10.77.0.1/24\nListenPort = 51820\n"
        hub_config = header
        suffix = os.urandom(3).hex()
        try:
            for index, (underlay, endpoint) in enumerate((("192.0.2.2/30", "192.0.2.1"), ("198.51.100.2/30", "198.51.100.1"))):
                ns, device = "llns" + str(index) + suffix, "llv" + str(index) + suffix
                private = call(["wg", "genkey"]).stdout.strip()
                public = call(["wg", "pubkey"], private + b"\n").stdout.strip()
                address = f"10.77.0.{index+2}"
                hub_config += b"\n[Peer]\nPublicKey = " + public + b"\nAllowedIPs = " + address.encode() + b"/32\n"
                call(["ip", "netns", "add", ns])
                created.append((ns, device))
                call(["ip", "link", "add", device, "type", "veth", "peer", "name", "eth0", "netns", ns])
                call(["ip", "address", "add", endpoint + "/30", "dev", device])
                call(["ip", "link", "set", device, "up"])
                call(["ip", "-n", ns, "address", "add", underlay, "dev", "eth0"])
                call(["ip", "-n", ns, "link", "set", "eth0", "up"])
                call(["ip", "-n", ns, "link", "set", "lo", "up"])
                directory = self.directory / ns
                directory.mkdir(mode=0o700)
                profile = directory / "wg0.conf"
                profile.write_bytes(b"[Interface]\nPrivateKey = " + private + b"\nAddress = " + address.encode() + b"/32\n\n[Peer]\nPublicKey = " + hub_public + b"\nEndpoint = " + endpoint.encode() + b":51820\nAllowedIPs = 10.77.0.0/24\nPersistentKeepalive = 25\n")
                profile.chmod(0o600)
                peers.append((ns, profile, address))
            self.wrapper("install", hub_config)
            self.wrapper("start")
            for ns, profile, address in peers:
                call(["ip", "netns", "exec", ns, "wg-quick", "up", str(profile)])
            call(["ip", "netns", "exec", peers[0][0], "ping", "-c", "2", "-W", "2", peers[1][2]])
            # Attempt an explicitly injected non-overlay route toward the real container.
            networks = json.loads(call(["docker", "inspect", "--format", "{{json .NetworkSettings.Networks}}", container]).stdout)
            destination = next(iter(networks.values()))["IPAddress"]
            ns = peers[0][0]
            call(["ip", "netns", "exec", ns, "wg", "set", "wg0", "peer", hub_public.decode(), "allowed-ips", "10.77.0.0/24," + destination + "/32"])
            call(["ip", "-n", ns, "route", "add", destination + "/32", "dev", "wg0"])
            # Observe each request at its destination: a reverse-path drop
            # cannot make a broken one-way boundary appear to work.
            pid = call(["docker", "inspect", "--format", "{{.State.Pid}}", container]).stdout.decode().strip()
            container_net = ["nsenter", "--target", pid, "--net", "--"]
            peer_net = ["ip", "netns", "exec", ns]
            destinations = ((container_net, "tcp dport 8080"), (peer_net, "icmp type echo-request"))
            for prefix, match in destinations:
                call(prefix + ["nft", "-f", "-"], ("table inet latchlane { chain arrivals { type filter hook input priority -200; policy accept; " + match + " counter; } }\n").encode())
            def arrivals(prefix):
                value = json.loads(call(prefix + ["nft", "-j", "list", "table", "inet", "latchlane"]).stdout)
                return sum(expr["counter"]["packets"] for item in value["nftables"] for expr in item.get("rule", {}).get("expr", []) if "counter" in expr)
            ports = json.loads(call(["docker", "inspect", "--format", "{{json .NetworkSettings.Ports}}", container]).stdout)
            url = "http://10.77.0.1:" + ports["8080/tcp"][0]["HostPort"] + "/"
            http = peer_net + ["curl", "--noproxy", "*", "--fail", "--silent", "--output", "/dev/null", "--connect-timeout", "2", "--max-time", "3", url]
            reverse = ["docker", "exec", container, "ping", "-c", "1", "-W", "2", peers[0][2]]
            call(["nft", "delete", "table", "inet", "latchlane"])
            try:
                before = [arrivals(prefix) for prefix, _ in destinations]
                call(http)
                call(reverse)
                after = [arrivals(prefix) for prefix, _ in destinations]
                self.assertTrue(all(new > old for old, new in zip(before, after)), "positive directional arrival missing")
            finally:
                call(["nft", "-f", "/etc/latchlane/latchlane.nft"])
            before = [arrivals(prefix) for prefix, _ in destinations]
            self.assertEqual(call(http, check=False).returncode, 28)
            self.assertEqual(call(reverse, check=False).returncode, 1)
            self.assertEqual([arrivals(prefix) for prefix, _ in destinations], before, "request crossed an isolation boundary")
        finally:
            # Revoke fixture membership using the durable wrapper, never restore old membership.
            self.wrapper("install", header)
            self.wrapper("start")
            for ns, device in reversed(created):
                call(["ip", "link", "delete", device], check=False)
                call(["ip", "netns", "delete", ns], check=False)

    def phase_06_actual_docker_backend_and_foreign_policy(self):
        image = os.environ.get("LATCHLANE_TEST_IMAGE", "latchlane-test:local")
        call(["systemctl", "start", "docker.service"])
        backend = call(["docker", "info", "--format", "{{json .FirewallBackend}}"], check=False)
        if backend.returncode or self.probe.docker_backend(backend.stdout) != os.environ["LATCHLANE_DOCKER_BACKEND"]:
            self.fail("actual Docker backend is not the requested matrix entry")
        call(["docker", "image", "inspect", image])  # Preloaded, never pull.
        name = "latchlane-vm-fixture"
        loopback = str(ipaddress.IPv4Address(0x7f000001))
        call(["docker", "run", "--pull=never", "--detach", "--name", name, "-p", str(ipaddress.IPv4Address(0)) + "::8080", image, "httpd", "-f", "-p", "8080"])
        try:
            ports = json.loads(call(["docker", "inspect", "--format", "{{json .NetworkSettings.Ports}}", name]).stdout)
            url = f"http://{loopback}:{ports['8080/tcp'][0]['HostPort']}/"
            def healthy():
                with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(url, timeout=5) as response:
                    response.read(65536)
                    return response.status == 200
            self.assertTrue(healthy())
            host = self.probe.snapshot()
            host["probe_uid"] = 0
            checks = self.probe.assess(host, "10.77.0.0/24", "12345")
            before = self.probe.normalized(json.loads(host["nft"]["stdout"]))
            self.assertTrue(checks["foreign_policy"], "native fixture must be compatible")
            self.installer.install(self.request())
            after = self.probe.snapshot()
            self.assertEqual(before, self.probe.normalized(json.loads(after["nft"]["stdout"])))
            self.relay_with_docker(name)
            self.assertTrue(healthy())
            self.assertEqual(self.sentinel, call(["nft", "-s", "-j", "list", "table", "inet", "latchlane_vm_sentinel"]).stdout)
        finally:
            call(["docker", "rm", "--force", name], check=False)
