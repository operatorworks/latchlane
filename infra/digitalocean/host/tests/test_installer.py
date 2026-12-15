"""Offline behavior controls; privileged guest gates remain separate."""

import boot_support as boot
import copy
import datetime
import fcntl
import guest_support as guest
import hashlib
import io
import ipaddress
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack, nullcontext
from pathlib import Path
from support import (
    wg_definition_fixture,
    HOST,
    POLICY,
    activation_model,
    admin,
    fixture,
    host_fixture,
    installer,
    isolated_main,
    load,
    owned_policy,
    pending_host_fixture,
    policy,
    probe,
    process_state,
    request_fixture,
    terraform_values,
)
from types import SimpleNamespace
from unittest.mock import patch


class InstallerPublication(unittest.TestCase):

    def test_interrupted_wg_publication_and_cache_window(self):
        for stage in ('intent', 'empty_directory', 'before_dropin', 'after_dropin', 'one_pin', 'both_pins', 'before_reload'):
            for cached in (False, True):
                with self.subTest(stage=stage, cached=cached):
                    host, policy = pending_host_fixture()
                    host['wg_metadata']['override'] = stage != 'intent'
                    if stage in ('one_pin', 'both_pins', 'before_reload'):
                        host['hub_policy'] = {'data': policy}
                    if stage in ('both_pins', 'before_reload'):
                        host['table_owner'] = {'data': policy}
                    if cached:
                        host['wg_definition'] = wg_definition_fixture(owned=True)
                    self.assertTrue(probe.assess(host, policy['overlay_cidr'], '12345')['wg0_owner'])
                    for change in ('disk', 'target', 'foreign_dropin', 'pin'):
                        bad = copy.deepcopy(host)
                        if change == 'disk': bad['wg_pending_disk'] = False
                        if change == 'target': bad['install_journal']['data']['target_sha256'] = '0' * 64
                        if change == 'foreign_dropin': bad['wg_definition']['stdout'] += 'DropInPaths=/etc/foreign.conf\n'
                        if change == 'pin': bad['hub_policy'] = {'data': {**policy, 'port': 1}}
                        # With no override/assets, unused stock wg0 remains legitimate.
                        if stage != 'intent':
                            self.assertFalse(probe.assess(bad, policy['overlay_cidr'], '12345')['wg0_owner'])

    def test_quiesce_requires_actual_interface_absence(self):
        for present, ok in ((True, True), (False, False), (False, True)):
            fake_probe = SimpleNamespace(source_fingerprint=probe.source_fingerprint, policy_fingerprint=probe.policy_fingerprint, target_fingerprint=probe.target_fingerprint, wg_definition_safe=probe.wg_definition_safe, snapshot=lambda: {'addresses': {'ok': ok, 'stdout': json.dumps([{'ifname': 'wg0'}] if present else [])}})
            with patch.object(installer, 'command') as command:
                if present or not ok:
                    with self.assertRaises(installer.Blocked): installer.quiesce_owned(fake_probe)
                else: installer.quiesce_owned(fake_probe)
                self.assertEqual(command.call_args.args[0], ['/usr/bin/systemctl', 'stop', 'wg-quick@wg0.service'])

    def test_install_interruptions_retry_through_real_assessment(self):
        request = request_fixture()
        target = hashlib.sha256(b'12345:fixture').hexdigest()
        for stage in ('empty_directory', 'before_dropin', 'after_dropin', 'one_pin', 'both_pins', 'before_reload'):
            with self.subTest(stage=stage):
                files, dirs, fault = {}, set(), [stage]
                account = [False]
                journal_path = str(installer.STATE / 'install-journal.json')
                policy = {'overlay_cidr': request['overlay_cidr'], 'interface': 'wg0', 'port': 51820}
                def interrupt(point):
                    if fault[0] == point:
                        fault[0] = None
                        raise InterruptedError('fixture interruption')
                def mkdir(path, mode):
                    dirs.add(str(path))
                    if str(path) == str(Path(probe.WG_DROPIN).parent):
                        self.assertTrue(json.loads(files[journal_path])['wg_pending'])
                        interrupt('empty_directory')
                def snapshot():
                    host = host_fixture()
                    host.update(machine_hash='fixture')
                    if journal_path in files:
                        host['install_journal'] = {'data': json.loads(files[journal_path])}
                    host['wg_metadata']['override'] = str(Path(probe.WG_DROPIN).parent) in dirs
                    expected = (HOST / 'wg0-policy.conf').read_bytes()
                    host['wg_pending_disk'] = {'safe': True, 'dropin_sha256': hashlib.sha256(files[probe.WG_DROPIN]).hexdigest() if probe.WG_DROPIN in files else None}
                    for path, field in (('/etc/latchlane/hub.json', 'hub_policy'), ('/etc/latchlane/table-owner.json', 'table_owner')):
                        if path in files: host[field] = {'data': json.loads(files[path])}
                    if probe.POLICY_UNIT in files:
                        owned_policy(host)
                        if 'install_journal' in host:
                            host['install_journal']['data'].setdefault('pending', []).append(probe.POLICY_UNIT)
                    if account[0]:
                        host['admin'] = {'present': True, 'uid': 1001, 'password_locked': True,
                            'groups': {'ok': True, 'stdout': 'latchlane-admin'},
                            'sudo': {'ok': False, 'stdout': '', 'no_grants': True}}
                    return host
                def write(path, raw, mode=0o600):
                    if path == probe.WG_DROPIN: interrupt('before_dropin')
                    files[path] = raw
                    if path == probe.WG_DROPIN: interrupt('after_dropin')
                    if path == '/etc/latchlane/hub.json': interrupt('one_pin')
                    if path == '/etc/latchlane/table-owner.json': interrupt('both_pins')
                    return True
                def atomic(path, raw, mode=0o600):
                    if path == journal_path:
                        files[path] = raw
                    else:
                        write(path, raw, mode)
                def command(argv, check=True):
                    if 'useradd' in argv[0]: account[0] = True
                    return SimpleNamespace(stdout=b'authorizedkeysfile /etc/latchlane-ssh/authorized_keys\nauthorizedkeyscommand none\ntrustedusercakeys none\nauthenticationmethods publickey\npubkeyauthentication yes\n')
                fake_admin = SimpleNamespace(secure=lambda *a: None, read=lambda path: files[path], atomic=atomic)
                fake_probe = SimpleNamespace(source_fingerprint=probe.source_fingerprint, policy_fingerprint=probe.policy_fingerprint, target_fingerprint=probe.target_fingerprint, wg_definition_safe=probe.wg_definition_safe, snapshot=snapshot, assess=probe.assess)
                with ExitStack() as stack:
                    stack.enter_context(patch.object(installer, 'conditional_authentication_safe'))
                    stack.enter_context(patch.object(installer, 'ssh_startup', return_value=[]))
                    stack.enter_context(patch.object(installer.os, 'geteuid', return_value=0))
                    stack.enter_context(patch.object(installer, 'verify_owner'))
                    stack.enter_context(patch.object(installer, 'read_journal', side_effect=lambda a, path: fake_admin.read(path)))
                    stack.enter_context(patch.object(installer, 'module', side_effect=lambda name: probe if name == 'host-probe' else fake_admin))
                    stack.enter_context(patch.object(installer, 'mkdir', side_effect=mkdir))
                    stack.enter_context(patch.object(Path, 'exists', lambda path: str(path) in files))
                    stack.enter_context(patch.object(installer, 'public_read', side_effect=lambda path, _: files[path]))
                    stack.enter_context(patch.object(installer, 'durable_file'))
                    stack.enter_context(patch.object(Path, 'lstat', return_value=SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o600, st_nlink=1)))
                    stack.enter_context(patch.object(installer.os.path, 'lexists', side_effect=lambda path: str(path) in files))
                    stack.enter_context(patch.object(installer, 'command', side_effect=command))
                    stack.enter_context(patch.object(installer, 'verify_admin_privileges'))
                    stack.enter_context(patch.object(installer, 'publish_grants'))
                    stack.enter_context(patch.object(installer, 'activate_policy', side_effect=lambda *a: interrupt('before_reload')))
                    stack.enter_context(patch.object(installer, 'ensure_forwarding'))
                    stack.enter_context(patch.object(installer, 'reload_ssh'))
                    with self.assertRaises(InterruptedError):
                        installer.install_locked(request, ipaddress.ip_network(request['overlay_cidr']), fake_probe, fake_admin, target)
                    self.assertTrue(probe.assess(snapshot(), request['overlay_cidr'], '12345')['wg0_owner'])
                    self.assertTrue(installer.install_locked(request, ipaddress.ip_network(request['overlay_cidr']), fake_probe, fake_admin, target)['installed'])
                    self.assertEqual(json.loads(files['/etc/latchlane/hub.json']), policy)
                    self.assertEqual(files['/etc/latchlane/latchlane.nft'], files['/usr/local/lib/latchlane/policy-reference.nft'])
                    self.assertIn(b'# Dedicated overlay policy;', files['/usr/local/lib/latchlane/policy-reference.nft'])
                    self.assertEqual(files['/usr/local/lib/latchlane/latchlane-admin.py'], (HOST / 'latchlane-admin.py').read_bytes())


class InstallerTests(unittest.TestCase):
    def test_conditional_authentication_includes(self):
        root = '/fixture/sshd_config'
        for branch, allowed in (('Match User root Address 198.51.100.0/24\nPermitRootLogin yes\n', False),
                ('Match User root\nPasswordAuthentication yes\n', False),
                ('Match=User root\nPasswordAuthentication=yes\n', False),
                ('Match User root\nPasswordAuthentication = yes\n', False),
                ('Match all\nKbdInteractiveAuthentication yes\n', False),
                ('Match User fixture-owner\nAuthorizedKeysFile .ssh/authorized_keys\n', True),
                ('Match User root\nPermitRootLogin no\nPasswordAuthentication no\n', True),
                ('Match LocalNetwork all\n', False)):
            for included in (False, True):
                files = {root: b'PasswordAuthentication yes\n'}
                if included:
                    files[root] += b'Include /fixture/branch.conf\n'
                    files['/fixture/branch.conf'] = branch.encode()
                else: files[root] += branch.encode()
                check = lambda: installer.conditional_authentication_safe(root, files.__getitem__, lambda pattern: [pattern] if pattern in files else [])
                if allowed: check()
                else:
                    with self.assertRaises(installer.Blocked): check()

    def test_tools_positive_harden_and_approved_install_path(self):
        request = request_fixture()
        request['action'] = 'harden'
        host = host_fixture()
        host['machine_hash'] = 'fixture'
        target = hashlib.sha256(b'12345:fixture').hexdigest()
        fake_probe = SimpleNamespace(source_fingerprint=probe.source_fingerprint, policy_fingerprint=probe.policy_fingerprint, target_fingerprint=probe.target_fingerprint, wg_definition_safe=probe.wg_definition_safe, snapshot=lambda: host, assess=probe.assess)
        fake_admin = SimpleNamespace(atomic=lambda *a: None)
        with patch.object(installer.os, 'geteuid', return_value=0), patch.object(installer, 'verify_owner'), patch.object(Path, 'exists', return_value=False), patch.object(installer, 'ssh_startup', return_value=[]), patch.object(installer, 'hardening_contexts'), patch.object(installer, 'verify_admin_privileges'), patch.object(installer, 'read_journal', return_value=json.dumps({'target_sha256': target, 'pending': []}).encode()), patch.object(installer, 'harden') as harden:
            self.assertTrue(installer.install_locked(request, ipaddress.ip_network(POLICY['overlay_cidr']), fake_probe, fake_admin, target)['installed'])
            harden.assert_called_once()
        request.update(action='install', install_packages=True)
        host['tools']['wg-quick'] = False
        with patch.object(installer.os, 'geteuid', return_value=0), patch.object(installer, 'verify_owner'), patch.object(Path, 'exists', return_value=False), patch.object(installer, 'ssh_startup', return_value=[]), patch.object(installer, 'command', return_value=SimpleNamespace(stdout=b'')) as command, patch.object(installer, 'mkdir') as mkdir:
            with self.assertRaisesRegex(installer.Blocked, 'package_prerequisites_failed'):
                installer.install_locked(request, ipaddress.ip_network(POLICY['overlay_cidr']), fake_probe, fake_admin, target)
            self.assertEqual(command.call_args.args[0], ['/usr/bin/apt-get', 'install', '-y', '--no-upgrade', '--no-install-recommends', 'wireguard-tools', 'nftables'])
            mkdir.assert_not_called()
        request.update(install_packages=False, approved_target_sha256=target)
        request['preflight']['target_sha256'] = target
        with patch.object(installer.os, 'geteuid', return_value=0), patch.object(installer, 'module', return_value=fake_probe), patch.object(installer, 'verify_owner') as owner, patch.object(installer, 'mkdir') as mkdir:
            with self.assertRaisesRegex(installer.Blocked, 'mutable_host_conditions_changed'): installer.install(request)
            owner.assert_not_called()
            mkdir.assert_not_called()

    def test_grant_transition_crash_rerun(self):
        for crash_after_remove in (False, True):
            with tempfile.TemporaryDirectory() as directory:
                foundation, bounded = (Path(directory) / name for name in ("foundation", "bounded"))
                foundation.write_text("fixture-owner ALL=(ALL) NOPASSWD:ALL\nlatchlane-admin ALL=(ALL) NOPASSWD:ALL\n")
                def write(path, raw, mode):
                    if path == str(foundation) and not crash_after_remove:
                        raise InterruptedError("fixture crash before removal")
                    Path(path).write_bytes(raw)
                    if path == str(foundation):
                        raise InterruptedError("fixture crash after removal")
                with patch.object(installer, "validate_sudoers"), patch.object(installer, "command"):
                    with self.assertRaises(InterruptedError):
                        installer.publish_grants({**request_fixture(), "restrict_admin": True}, write, foundation, bounded)
                    host = host_fixture()
                    full = "latchlane-admin ALL=(ALL) NOPASSWD:ALL" in foundation.read_text()
                    grants = ["(root) NOPASSWD: " + line.split("NOPASSWD:", 1)[1].strip() for line in bounded.read_text().splitlines() if line.startswith("latchlane-admin ")]
                    host["admin"] = {"present": True, "uid": 1001, "password_locked": True, "known_foundation_grant": full, "groups": {"ok": True, "stdout": "latchlane-admin"}, "sudo": {"ok": True, "stdout": "\n".join(grants + (["(ALL) NOPASSWD: ALL"] if full else []))}}
                    self.assertTrue(probe.assess(host, POLICY["overlay_cidr"], "12345")["admin_sudo"])
                    installer.publish_grants({**request_fixture(), "restrict_admin": True}, lambda path, raw, mode: Path(path).write_bytes(raw), foundation, bounded)
                self.assertEqual(foundation.read_text(), "fixture-owner ALL=(ALL) NOPASSWD:ALL\n")

    def test_distinct_owner_before_mutation(self):
        request = request_fixture()
        host = host_fixture()
        host["admin"] = {"present": True, "uid": 1002}
        with patch.object(installer.os, "geteuid", return_value=0), patch.object(installer.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=1002)), patch.object(installer, "command", return_value=subprocess.CompletedProcess([], 0, b"(ALL) NOPASSWD: ALL\n")):
            with self.assertRaisesRegex(installer.Blocked, "distinct_owner"):
                installer.verify_owner(host, request)
            host["admin"]["uid"] = 1001
            installer.verify_owner(host, request)
            request["preflight"]["owner_identity"]["user"] = "latchlane-admin"
            with self.assertRaises(installer.Blocked):
                installer.verify_owner(host, request)

    def test_active_only_reload(self):
        for state, allowed, reload in (("inactive", True, False), ("active", True, True), ("failed", False, False), ("unknown", False, False)):
            calls = []
            def command(argv):
                calls.append(argv)
                return subprocess.CompletedProcess(argv, 0, (state + "\n").encode())
            with patch.object(installer, "command", side_effect=command):
                if allowed:
                    installer.reload_ssh()
                else:
                    with self.assertRaises(installer.Blocked):
                        installer.reload_ssh()
            self.assertEqual(any("reload" in argv for argv in calls), reload)

    def test_add_failure_keeps_only_previously_confirmed_intent(self):
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            config, rollout = activation_model(stack, directory, 1)
            stack.enter_context(patch.object(admin, "require_live_owner"))
            stack.enter_context(patch.object(admin, "present", return_value=True))
            stack.enter_context(patch.object(admin, "live_peers", return_value=admin.parse(fixture(1), POLICY)[1]))
            admin.save_rollout("applied", admin.revision(admin.parse(fixture(1), POLICY)))
            prior = rollout.read_bytes()
            atomic = admin.atomic
            def fail(path, *args, **kwargs):
                if path == str(config):
                    raise admin.Rejected("rejected_before_replace")
                return atomic(path, *args, **kwargs)
            stack.enter_context(patch.object(admin, "atomic", side_effect=fail))
            stack.enter_context(patch.object(admin.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(fixture(2)))))
            with self.assertRaises(admin.Rejected):
                admin.execute("install", POLICY, admin.sys.stdin.buffer.getvalue())
            self.assertEqual(rollout.read_bytes(), prior)

    def test_missing_unused_template_allows_approved_package_prerequisite(self):
        host = host_fixture()
        host["tools"]["wg"] = False
        host["wg_unit"] = {"ok": False, "returncode": 1, "stdout": "LoadState=not-found\nActiveState=inactive\nUnitFileState=\n"}
        host["wg_definition"] = {"ok": False, "returncode": 1, "stdout": "FragmentPath=\nDropInPaths=\n"}
        self.assertTrue(probe.assess(host, POLICY["overlay_cidr"], "12345")["wg0_owner"])
        host["wg_metadata"]["profile"] = True
        self.assertFalse(probe.assess(host, POLICY["overlay_cidr"], "12345")["wg0_owner"])

    def test_postrouting_map_requires_proven_irrelevant_interface(self):
        items = [{"chain": {"family": "ip", "table": "fixture", "name": "post", "hook": "postrouting", "policy": "accept"}},
                 {"map": {"family": "ip", "table": "fixture", "name": "ports", "type": "ifname", "map": "verdict", "elem": [["fixture-bridge", {"drop": None}]]}},
                 {"rule": {"family": "ip", "table": "fixture", "chain": "post", "expr": [{"vmap": {"key": {"meta": {"key": "oifname"}}, "data": "@ports"}}]}}]
        self.assertFalse(probe.foreign_safe(items, False))
        self.assertTrue(probe.foreign_safe(items, False, isolated_bridges={"fixture-bridge"}))
        items[1]["map"]["elem"][0][0] = "fixture-underlay"
        self.assertFalse(probe.foreign_safe(items, False, isolated_bridges={"fixture-bridge"}))

    def test_public_key_directory_and_file_survive_private_umask(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as directory, patch.object(admin, "secure"):
            public = Path(directory) / "ssh-public"
            private = Path(directory) / "privileged-policy"
            real_stat = Path.lstat
            def root_stat(path):
                info = real_stat(path)
                return SimpleNamespace(st_mode=info.st_mode, st_uid=0, st_nlink=info.st_nlink)
            previous_umask = os.umask(0o077)
            try:
                with patch.object(Path, "lstat", root_stat):
                    installer.mkdir(public, 0o755)
                    installer.mkdir(private, 0o700)
                admin.atomic(str(public / "authorized_keys"), b"public fixture\n", 0o644)
            finally:
                os.umask(previous_umask)
            self.assertEqual(public.stat().st_mode & 0o777, 0o755)
            self.assertEqual((public / "authorized_keys").stat().st_mode & 0o777, 0o644)
            self.assertEqual(private.stat().st_mode & 0o777, 0o700)

    def test_active_policy_unit_with_missing_or_changed_table_reconciles(self):
        live = {"wg_definition": wg_definition_fixture(owned=True), "nft": {"ok": True, "stdout": (HOST / "tests/policy-live.json").read_text()}}
        owned_policy(live)
        journal = {}
        for initial, unit_pending, policy_pending, reload in ((live, False, False, False), ({"nft": {"ok": True, "stdout": '{"nftables":[]}'}}, False, False, True), (live, True, True, True)):
            calls = []
            def command(argv, check=True):
                calls.append(argv)
                return subprocess.CompletedProcess(argv, 0)
            fake_probe = unittest.mock.Mock()
            fake_probe.target_fingerprint = probe.target_fingerprint
            fake_probe.wg_definition_safe = probe.wg_definition_safe
            fake_probe.snapshot.return_value = live
            with patch.object(installer, "command", side_effect=command), patch.object(installer.module("latchlane-admin"), "read", return_value=json.dumps(POLICY).encode()):
                installer.activate_policy(initial, journal.copy(), unit_pending, policy_pending, fake_probe)
            self.assertEqual(any("reload" in call for call in calls), reload)
            self.assertEqual(any("daemon-reload" in call for call in calls), unit_pending)
        calls = []
        fake_probe.snapshot.return_value = {**live, "nft": {"ok": True, "stdout": '{"nftables":[]}'}}
        with patch.object(installer, "command", side_effect=command), patch.object(installer.module("latchlane-admin"), "read", return_value=json.dumps(POLICY).encode()), self.assertRaisesRegex(installer.Blocked, "live_policy_missing"):
            installer.activate_policy(live, journal.copy(), False, False, fake_probe)
        self.assertTrue(any("stop" in call for call in calls))

    def test_overlay_migration_blocked_before_any_asset_write(self):
        import hashlib
        import ipaddress
        request = request_fixture()
        host = host_fixture()
        host["machine_hash"] = "fixture"
        target = hashlib.sha256(b"12345:fixture").hexdigest()
        fake_probe = unittest.mock.Mock()
        fake_probe.target_fingerprint = probe.target_fingerprint
        fake_probe.wg_definition_safe = probe.wg_definition_safe
        fake_probe.snapshot.return_value = host
        fake_probe.assess.return_value = {"tools": True}
        fake_admin = unittest.mock.Mock()
        fake_admin.read.return_value = json.dumps({**POLICY, "overlay_cidr": "10.231.77.0/24"}).encode()
        with patch.object(Path, "exists", return_value=True), patch.object(installer, "command") as command, patch.object(installer, "verify_owner"):
            with self.assertRaisesRegex(installer.Blocked, "owner_policy_migration_required"):
                installer.install_locked(request, ipaddress.ip_network("10.77.0.0/24"), fake_probe, fake_admin, target)
            fake_admin.atomic.assert_not_called()
            command.assert_not_called()

    def test_inside_lock_tools_decision_uses_fresh_assessment(self):
        import hashlib
        import ipaddress
        request, host = request_fixture(), host_fixture()
        host["machine_hash"] = "fixture"
        fake_probe = unittest.mock.Mock()
        fake_probe.target_fingerprint = probe.target_fingerprint
        fake_probe.wg_definition_safe = probe.wg_definition_safe
        fake_probe.snapshot.return_value = host
        fake_probe.assess.return_value = {"tools": False}
        with patch.object(Path, "exists", return_value=False), patch.object(installer, "command") as command, patch.object(installer, "verify_owner"):
            with self.assertRaisesRegex(installer.Blocked, "mutable_host_conditions_changed"):
                installer.install_locked(request, ipaddress.ip_network("10.77.0.0/24"), fake_probe, unittest.mock.Mock(), hashlib.sha256(b"12345:fixture").hexdigest())
            command.assert_not_called()

    def test_pending_equal_public_file_requests_activation(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as directory, patch.object(installer, "mkdir"), patch.object(admin, "secure"):
            path = Path(directory) / "asset"
            path.write_bytes(b"current")
            os.chmod(path, 0o644)
            journal = {"files": {}, "pending": [str(path)]}
            writer = installer.OwnedFiles(admin, journal, lambda: None)
            real_stat = Path.lstat
            def root_stat(path):
                info = real_stat(path)
                return SimpleNamespace(st_mode=info.st_mode, st_uid=0, st_nlink=info.st_nlink)
            with patch.object(Path, "lstat", root_stat):
                self.assertTrue(writer.write(str(path), b"current", 0o644))
                journal["pending"].clear()
                self.assertFalse(writer.write(str(path), b"current", 0o644))

    def test_journal_failure_preserves_live_public_modes(self):
        from types import SimpleNamespace
        for mode in (0o440, 0o755):
            with tempfile.TemporaryDirectory() as directory, patch.object(installer, "mkdir"), patch.object(admin, "secure"):
                path = Path(directory) / "asset"
                path.write_bytes(b"old")
                os.chmod(path, mode)
                def fail():
                    raise admin.Rejected("journal_failure")
                writer = installer.OwnedFiles(admin, {"files": {}, "pending": []}, fail)
                real_stat = Path.lstat
                def root_stat(path):
                    info = real_stat(path)
                    return SimpleNamespace(st_mode=info.st_mode, st_uid=0, st_nlink=info.st_nlink)
                with patch.object(Path, "lstat", root_stat), self.assertRaisesRegex(admin.Rejected, "journal_failure"):
                    writer.write(str(path), b"new", mode)
                self.assertEqual(path.read_bytes(), b"old")
                self.assertEqual(path.stat().st_mode & 0o777, mode)

    def test_lock_released_on_success_and_failure(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(installer.module("latchlane-admin"), "secure"):
            path = str(Path(directory) / "lock")
            for failure in (False, True):
                try:
                    with admin.rollout_lock(path):
                        if failure:
                            raise installer.Blocked("fixture")
                except installer.Blocked:
                    pass
                with open(path, "wb") as other:
                    fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_stable_admin_exception_identity(self):
        self.assertIs(installer.module("latchlane-admin"), installer.module("latchlane-admin"))
        self.assertIs(installer.AdminRejected, installer.module("latchlane-admin").Rejected)

    def test_public_atomic_mode_never_changes_old_live_inode(self):
        for mode in (0o440, 0o755, 0o644):
            with tempfile.TemporaryDirectory() as directory, patch.object(admin, "secure"):
                path = Path(directory) / "asset"
                path.write_bytes(b"old")
                os.chmod(path, mode)
                replace = os.replace
                def check(source, destination):
                    self.assertEqual(path.stat().st_mode & 0o777, mode)
                    self.assertEqual(Path(source).stat().st_mode & 0o777, mode)
                    replace(source, destination)
                with patch.object(admin.os, "replace", side_effect=check):
                    admin.atomic(str(path), b"new", mode)
                self.assertEqual(path.stat().st_mode & 0o777, mode)

    def test_fresh_timestamp_requires_explicit_utc(self):
        with self.assertRaisesRegex(installer.Blocked, "timestamp_requires_utc_offset"):
            installer.fresh("2026-12-14T12:00:00")
        self.assertTrue(installer.fresh(datetime.datetime.now(datetime.timezone.utc).isoformat()))

    def test_restricted_admin_needs_no_new_approval(self):
        host = {"admin": {"present": True, "groups": {"ok": True, "stdout": "latchlane-admin"}, "sudo": {"stdout": "(root) NOPASSWD: NOSETENV: /usr/local/sbin/latchlane-admin status"}}}
        for action in ("install", "harden"):
            installer.existing_admin(host, {"action": action, "restrict_admin": False})
        host["admin"]["known_foundation_grant"] = True
        host["admin"]["sudo"]["stdout"] = "(ALL) NOPASSWD: ALL"
        with self.assertRaisesRegex(installer.Blocked, "approval_required"):
            installer.existing_admin(host, {"action": "install", "restrict_admin": False})

    def test_action_inspector_binds_artifact_target_and_format(self):
        actions = load("inspect-actions")
        value = {"complete": True, "format_version": "1.2", "planned_values": terraform_values(), "variables": {"target": {"value": "existing"}}}
        actions.inspect(value, "terraform", "existing", "existing")
        for update in ({"format_version": "999.0"}, {"variables": {"target": {"value": "new"}}}, {"planned_values": []}):
            with self.assertRaises(actions.Unsafe):
                actions.inspect({**value, **update}, "terraform", "existing", "existing")

    def test_freshness_fingerprints_and_policy(self):
        request = request_fixture()
        installer.validate_request(request)
        for field in ("approved_source_sha256", "approved_inputs_sha256", "approved_target_sha256", "ssh_public_key", "overlay_cidr"):
            bad = copy.deepcopy(request)
            bad[field] = "bad"
            with self.assertRaises((installer.Blocked, ValueError)):
                installer.validate_request(bad)
        request["preflight"]["timestamp"] = "2000-01-01T00:00:00+00:00"
        with self.assertRaisesRegex(installer.Blocked, "stale"):
            installer.validate_request(request)

    def test_report_expires_under_lock_before_writes(self):
        request = request_fixture()
        request['preflight']['timestamp'] = '2000-01-01T00:00:00+00:00'
        host = host_fixture()
        host['machine_hash'] = 'fixture'
        target = hashlib.sha256(b'12345:fixture').hexdigest()
        with patch.object(installer, 'verify_owner'), patch.object(installer, 'mkdir') as mkdir, patch.object(installer, 'command') as command:
            with self.assertRaisesRegex(installer.Blocked, 'stale'):
                installer.install_locked(request, ipaddress.ip_network(POLICY['overlay_cidr']), SimpleNamespace(source_fingerprint=probe.source_fingerprint, policy_fingerprint=probe.policy_fingerprint, target_fingerprint=probe.target_fingerprint, wg_definition_safe=probe.wg_definition_safe, snapshot=lambda: host, assess=lambda *a: {'tools': True}), admin, target)
            mkdir.assert_not_called()
            command.assert_not_called()

    def test_stdin_precedes_real_lock_and_publication_holds_it(self):
        with tempfile.TemporaryDirectory() as directory:
            lock = str(Path(directory) / 'admin.lock')
            script = 'import fcntl,sys; f=open(sys.argv[1],"a"); fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)'
            def acquire():
                return subprocess.run([sys.executable, '-IB', '-c', script, lock], capture_output=True, timeout=3).returncode
            class Candidate:
                def read(self, limit):
                    self_test.assertEqual(acquire(), 0)
                    return fixture(1)
            self_test = self
            def publish(verb, policy, raw):
                self.assertEqual(verb, 'install')
                self.assertEqual(raw, fixture(1))
                self.assertNotEqual(acquire(), 0)
                return {'rollout': 'durable'}
            with patch.object(admin, 'SCRATCH', directory), patch.object(admin, 'secure'), patch.object(admin.os, 'geteuid', return_value=0), patch.object(admin.sys, 'argv', ['wrapper', 'install']), patch.object(admin.sys, 'stdin', SimpleNamespace(buffer=Candidate())), patch.object(admin, 'read', return_value=json.dumps(POLICY).encode()), patch.object(admin, 'execute', side_effect=publish), patch.object(admin.sys, 'stdout', io.StringIO()):
                self.assertEqual(isolated_main(admin), 0)
            self.assertEqual(acquire(), 0)


    def test_actual_pending_retry_fsync_failure_and_completed_fastpath(self):
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            path = str(Path(directory) / 'public-dummy')
            journal = {'files': {}, 'pending': []}
            original_lstat, original_fsync = Path.lstat, os.fsync
            def metadata(p):
                info = original_lstat(p)
                return SimpleNamespace(st_uid=0, st_mode=info.st_mode, st_nlink=info.st_nlink)
            stack.enter_context(patch.object(installer, 'mkdir'))
            stack.enter_context(patch.object(admin, 'secure'))
            stack.enter_context(patch.object(Path, 'lstat', metadata))
            writer = installer.OwnedFiles(admin, journal, lambda: None)
            def fail_parent(fd):
                if stat.S_ISDIR(os.fstat(fd).st_mode): raise OSError('synthetic parent fsync')
                return original_fsync(fd)
            with patch.object(os, 'fsync', side_effect=fail_parent):
                with self.assertRaisesRegex(admin.Rejected, 'replaced_durability_uncertain'):
                    writer.write(path, b'public dummy', 0o600)
            self.assertIn(path, journal['pending'])
            self.assertEqual(Path(path).read_bytes(), b'public dummy')
            with patch.object(os, 'fsync', side_effect=fail_parent) as fsync:
                with self.assertRaises(OSError): writer.write(path, b'public dummy', 0o600)
                self.assertEqual(fsync.call_count, 2)
            self.assertIn(path, journal['pending'])
            before = Path(path).stat().st_mtime_ns
            with patch.object(os, 'fsync', wraps=original_fsync) as fsync:
                self.assertTrue(writer.write(path, b'public dummy', 0o600))
                self.assertEqual(fsync.call_count, 2)
            journal['pending'].clear()
            with patch.object(os, 'fsync') as fsync:
                self.assertFalse(writer.write(path, b'public dummy', 0o600))
                fsync.assert_not_called()
            self.assertEqual(before, Path(path).stat().st_mtime_ns)

    def test_actual_role_home_consumer_and_comment_identity(self):
        owner, routine = 'ssh-ed25519 owner', 'ssh-ed25519 routine'
        with tempfile.TemporaryDirectory() as directory:
            homes = {name: Path(directory) / name for name in ('latchlane-owner', 'latchlane-admin', 'root')}
            for name, key in (('latchlane-owner', owner), ('latchlane-admin', routine)):
                (homes[name] / '.ssh').mkdir(parents=True)
                (homes[name] / '.ssh/authorized_keys').write_text(key + ' cloud-comment\n')
            # Only the cloud-init role-home files exist. Exercise the exact boot seam,
            # including dynamic passwd homes, without any dedicated existing-host file.
            lookup = lambda name: SimpleNamespace(pw_dir=str(homes[name]))
            with patch.object(boot.pwd, 'getpwnam', side_effect=lookup):
                boot.require_newhost_key_files(owner + ' external-comment', routine)
                owner_path = homes['latchlane-owner'] / '.ssh/authorized_keys'
                owner_path.unlink()
                with self.assertRaises(FileNotFoundError):
                    boot.require_newhost_key_files(owner, routine)
                owner_path.write_text(owner)
                (homes['latchlane-admin'] / '.ssh/authorized_keys').unlink()
                with self.assertRaises(FileNotFoundError):
                    boot.require_newhost_key_files(owner, routine)
        for owner_lines, routine_lines in ((owner + '\n' + owner, routine), (routine, owner),
                (owner, 'restrict ' + routine), (owner, routine + '\nssh-ed25519 extra')):
            with self.assertRaises(AssertionError):
                boot.require_account_keys(owner, routine, owner_lines, routine_lines, '')

    def test_actual_main_and_install_locked_failure_after_owner_write(self):
        request = request_fixture()
        host = host_fixture()
        host.update(machine_hash='fixture', hub_policy={'data': POLICY}, table_owner={'data': POLICY})
        host['admin']['present'] = True
        request['approved_target_sha256'] = hashlib.sha256(b'12345:fixture').hexdigest()
        network = ipaddress.ip_network(POLICY['overlay_cidr'])
        original_write = installer.OwnedFiles.write
        for entry, state in ((entry, state) for entry in ('direct', 'main') for state in ('unchanged', 'changed', 'pending')):
            journal = {'target_sha256': request['approved_target_sha256'], 'pending': [], 'files': {}}
            writes, stopped = [], []
            files, modes = {}, {}
            for asset in json.loads((HOST / 'assets.json').read_text()):
                if asset['source'] == 'sudoers-latchlane-admin':
                    continue
                files[asset['path']] = (HOST / asset['source']).read_bytes().replace(
                    b'@OVERLAY_CIDR@', str(network).encode()).replace(
                    b'@OVERLAY_HUB@', str(network.network_address + 1).encode())
                modes[asset['path']] = int(asset['mode'], 8)
            raw_policy = json.dumps(POLICY, sort_keys=True, separators=(',', ':')).encode()
            files.update({'/etc/latchlane/hub.json': raw_policy,
                          '/etc/latchlane/table-owner.json': raw_policy,
                          '/etc/latchlane-ssh/authorized_keys': (request['ssh_public_key'] + '\n').encode()})
            modes.update({'/etc/latchlane/hub.json': 0o600,
                          '/etc/latchlane/table-owner.json': 0o600,
                          '/etc/latchlane-ssh/authorized_keys': 0o644})
            if state == 'changed':
                files['/etc/latchlane/table-owner.json'] += b'\n'
            if state == 'pending':
                journal['pending'] = ['/etc/latchlane/table-owner.json']
            expected_writes = len(files)
            def write(writer, path, *args):
                changed = original_write(writer, path, *args)
                writes.append(changed)
                return changed
            def validate(*args):
                if len(writes) == expected_writes:
                    raise installer.Blocked('expired')
                return network
            fake_admin = SimpleNamespace(rollout_lock=lambda: nullcontext(), secure=lambda *a: None, read=lambda path: files[path],
                                         atomic=lambda path, raw, *a: files.update({path: raw}))
            fake_probe = SimpleNamespace(source_fingerprint=probe.source_fingerprint, policy_fingerprint=probe.policy_fingerprint, target_fingerprint=probe.target_fingerprint, wg_definition_safe=probe.wg_definition_safe, snapshot=lambda: host, assess=lambda *a: {'tools': True})
            modules = {'host-probe': fake_probe, 'latchlane-admin': fake_admin,
                       'input-validation': SimpleNamespace(read_regular=lambda *a: json.dumps(request).encode())}
            def command(argv, **kwargs):
                if 'stop' in argv: stopped.append(argv)
                return SimpleNamespace(stdout=b'')
            with ExitStack() as stack:
                for name in ('verify_owner', 'existing_admin', 'verify_admin_privileges', 'mkdir', 'publish_grants'):
                    stack.enter_context(patch.object(installer, name))
                stack.enter_context(patch.object(installer.os, 'geteuid', return_value=0))
                stack.enter_context(patch.object(installer.sys, 'argv', ['installer', '/fixture/request']))
                stack.enter_context(patch.object(installer.sys, 'stdout', io.StringIO()))
                stack.enter_context(patch.object(installer, 'module', side_effect=modules.__getitem__))
                stack.enter_context(patch.object(installer, 'validate_request', side_effect=validate))
                stack.enter_context(patch.object(installer, 'ssh_startup', return_value=[]))
                stack.enter_context(patch.object(admin, 'rollout_lock', return_value=nullcontext()))
                stack.enter_context(patch.object(installer, 'read_journal', return_value=json.dumps(journal)))
                stack.enter_context(patch.object(installer.OwnedFiles, 'write', new=write))
                stack.enter_context(patch.object(installer, 'durable_file'))
                stack.enter_context(patch.object(installer, 'public_read', side_effect=lambda path, _: files[path]))
                stack.enter_context(patch.object(Path, 'exists', return_value=True))
                stack.enter_context(patch.object(Path, 'lstat', lambda path: SimpleNamespace(
                    st_uid=0, st_mode=stat.S_IFREG | modes[str(path)], st_nlink=1)))
                stack.enter_context(patch.object(installer, 'command', side_effect=command))
                if entry == 'main':
                    self.assertEqual(isolated_main(installer), 1)
                else:
                    with self.assertRaisesRegex(installer.Blocked, 'expired'):
                        installer.install(request)
            self.assertEqual(len(writes), expected_writes)
            self.assertEqual(sum(writes), int(state != 'unchanged'))
            self.assertEqual(len(stopped), int(state != 'unchanged'))

    def test_installer_orders_policy_before_forwarding_and_requires_quiescence(self):
        request = request_fixture()
        host = host_fixture()
        host.update(machine_hash='fixture', ip_forward='0\n')
        host['addresses']['stdout'] = '[{"ifname":"wg0"}]'
        policy = {'overlay_cidr': request['overlay_cidr'], 'interface': 'wg0', 'port': 51820}
        host.update(hub_policy={'data': policy}, table_owner={'data': policy})
        host['wg_metadata']['profile'] = True
        target = hashlib.sha256(b'12345:fixture').hexdigest()
        for healthy, stop_fails, policy_fails in ((True, False, False), (False, False, False), (False, True, False), (False, False, True)):
            events = []
            journal = {'pending': [], 'files': {}, 'target_sha256': target}
            def activate(*args):
                events.append('verified_policy')
                if policy_fails: raise installer.Blocked('fixture_policy_failure')
            def quiesce(*args):
                events.append('quiesce')
                if stop_fails: raise installer.Blocked('owned_interface_still_present')
            persisted = []
            def atomic(path, raw, mode=0o600):
                if path.endswith('install-journal.json'):
                    persisted.append(json.loads(raw))
                else:
                    events.append('write')
            fake_admin = SimpleNamespace(atomic=atomic)
            fake_probe = SimpleNamespace(source_fingerprint=probe.source_fingerprint, policy_fingerprint=probe.policy_fingerprint, target_fingerprint=probe.target_fingerprint, wg_definition_safe=probe.wg_definition_safe, snapshot=lambda: host, assess=lambda *a: {'tools': True})
            with patch.object(installer, 'conditional_authentication_safe'), patch.object(installer, "ssh_startup", return_value=[]), patch.object(installer, 'verify_owner'), patch.object(Path, 'exists', return_value=False), patch.object(installer, 'live_policy_matches', return_value=healthy), patch.object(installer, 'quiesce_owned', side_effect=quiesce), patch.object(installer, 'read_journal', side_effect=lambda a, path: fake_admin.read(path)), patch.object(installer, 'module', side_effect=lambda name: probe if name == 'host-probe' else fake_admin), patch.object(installer, 'mkdir'), patch.object(installer.os.path, 'lexists', return_value=False), patch.object(installer, 'activate_policy', side_effect=activate), patch.object(installer, 'ensure_forwarding', side_effect=lambda *a: events.append('forwarding')), patch.object(installer, 'verify_admin_privileges'), patch.object(installer, 'publish_grants'), patch.object(installer, 'command', return_value=SimpleNamespace(stdout=b'authorizedkeysfile /etc/latchlane-ssh/authorized_keys\nauthorizedkeyscommand none\ntrustedusercakeys none\nauthenticationmethods publickey\npubkeyauthentication yes\n')), patch.object(installer, 'reload_ssh'):
                if stop_fails or policy_fails:
                    with self.assertRaises(installer.Blocked): installer.install_locked(request, ipaddress.ip_network(request['overlay_cidr']), fake_probe, fake_admin, target)
                    self.assertNotIn('forwarding', events)
                    if stop_fails: self.assertNotIn('write', events)
                else:
                    self.assertTrue(installer.install_locked(request, ipaddress.ip_network(request['overlay_cidr']), fake_probe, fake_admin, target)['installed'])
                    self.assertLess(events.index('verified_policy'), events.index('forwarding'))
                    self.assertEqual('quiesce' in events, not healthy)
                    self.assertTrue(all(record.get('wg_pending') is not True for record in persisted))


class ApprovalContracts(unittest.TestCase):
    def test_tools_exemption_is_preinstall_only_and_every_value_is_boolean(self):
        request = request_fixture()
        for action in ('install', 'harden'):
            for packages in (False, True, 1, None):
                request.update(action=action, install_packages=packages)
                for phase in (False, True):
                    allowed = phase and action == 'install' and packages is True
                    self.assertEqual(installer.checks_accepted({'tools': False, 'identity': True}, request, before_packages=phase), allowed)
                    self.assertFalse(installer.checks_accepted({'tools': False, 'identity': 1}, request, before_packages=phase))

    def test_process_state_restores_environment_and_umask_after_main_and_exception(self):
        with process_state():
            os.environ['PYTHONDONTWRITEBYTECODE'] = '1'
            os.environ['PATH'] = '/fixture/pinned-tools'
            os.umask(0o002)
            expected = os.environ.copy()
            for tool in (installer, admin):
                with patch.object(tool.os, 'geteuid', return_value=1001), patch.object(tool.sys, 'stdout', io.StringIO()):
                    self.assertEqual(isolated_main(tool), 1)
                self.assertEqual(os.environ, expected)
                observed = os.umask(0o002)
                self.assertEqual(observed, 0o002)
            with self.assertRaises(RuntimeError):
                with process_state():
                    os.environ.clear()
                    os.umask(0o077)
                    raise RuntimeError('fixture')
            self.assertEqual(os.environ, expected)
            self.assertEqual(os.umask(0o002), 0o002)


class ReservedForwardingFile(unittest.TestCase):
    def test_foreign_reserved_content_blocks_before_persistent_actions(self):
        host = host_fixture()
        host['machine_hash'] = 'fixture'
        host['sysctl_sources'] = {'/etc/sysctl.d/90-latchlane.conf': 'net.ipv4.ip_forward = 1\nvm.swappiness=10\n'}
        request = request_fixture()
        target = probe.target_fingerprint('12345', 'fixture')
        fake = SimpleNamespace(snapshot=lambda: host, assess=probe.assess, target_fingerprint=probe.target_fingerprint)
        with ExitStack() as stack:
            stack.enter_context(patch.object(installer.os, 'geteuid', return_value=0))
            stack.enter_context(patch.object(installer, 'validate_request'))
            command = stack.enter_context(patch.object(installer, 'command', side_effect=AssertionError('host command forbidden')))
            mkdir = stack.enter_context(patch.object(installer, 'mkdir', side_effect=AssertionError('persistent action forbidden')))
            with self.assertRaisesRegex(installer.Blocked, 'mutable_host_conditions_changed'):
                installer.install_locked(request, ipaddress.ip_network(POLICY['overlay_cidr']), fake, admin, target)
            command.assert_not_called()
            mkdir.assert_not_called()

    def test_late_foreign_content_blocks_actual_protected_read_boundary(self):
        from support import root_metadata
        canonical = '/etc/sysctl.d/90-latchlane.conf'
        for content, accepted in ((b'net.ipv4.ip_forward = 1\n', True),
                                  (b'net.ipv4.ip_forward = 1\nvm.swappiness=10\n', False)):
            with self.subTest(accepted=accepted), tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
                root = Path(directory)
                path = root / 'sysctl'
                path.write_bytes(content)
                path.chmod(0o644)
                real_path, real_read, real_lstat = Path, installer.public_read, os.lstat
                def metadata(name, *args, **kwargs):
                    info = real_lstat(name, *args, **kwargs)
                    return root_metadata(info, info.st_mode if str(name).startswith(str(root)) else info.st_mode & ~0o022)
                stack.enter_context(patch.object(admin.os, 'lstat', side_effect=metadata))
                stack.enter_context(patch.object(Path, 'lstat', lambda p: metadata(str(p))))
                stack.enter_context(patch.object(installer, 'Path', side_effect=lambda name: path if str(name) == canonical else real_path(name)))
                stack.enter_context(patch.object(installer, 'public_read', side_effect=lambda name, owner: real_read(str(path), owner)))
                stack.enter_context(patch.object(installer, 'mkdir'))
                atomic = stack.enter_context(patch.object(admin, 'atomic', side_effect=AssertionError('unexpected replacement')))
                journal = {'files': {}, 'pending': []}
                persist = stack.enter_context(patch.object(installer, 'durable_file'))
                writer = installer.OwnedFiles(admin, journal, lambda: self.fail('unexpected journal mutation'))
                if accepted:
                    self.assertFalse(writer.write(canonical, b'net.ipv4.ip_forward = 1\n', 0o644))
                else:
                    with self.assertRaisesRegex(installer.Blocked, 'reserved_sysctl_owner'):
                        writer.write(canonical, b'net.ipv4.ip_forward = 1\n', 0o644)
                self.assertEqual(path.read_bytes(), content)
                atomic.assert_not_called()
                persist.assert_not_called()
                self.assertEqual(journal, {'files': {}, 'pending': []})
