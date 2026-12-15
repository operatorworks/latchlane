"""Offline behavior controls; privileged guest gates remain separate."""

import ast
import copy
import datetime
import hashlib
import io
import ipaddress
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from contextlib import ExitStack, nullcontext
from pathlib import Path
from support import (
    HOST,
    POLICY,
    admin,
    hardening_evidence,
    host_fixture,
    installer,
    isolated_main,
    preflight,
    probe,
    request_fixture,
    scratch_ssh_writer,
)
from types import SimpleNamespace
from unittest.mock import patch


class SshPublication(unittest.TestCase):

    def test_expired_hardening_never_recovers_tunnel_or_creates_assets(self):
        request = request_fixture()
        request['action'] = 'harden'
        request['hardening_evidence'] = {'timestamp': '2000-01-01T00:00:00+00:00'}
        host = host_fixture()
        host.update(machine_hash='fixture', ip_forward='0\n')
        host['addresses']['stdout'] = '[{"ifname":"wg0"}]'
        fake_probe = SimpleNamespace(source_fingerprint=probe.source_fingerprint, policy_fingerprint=probe.policy_fingerprint, target_fingerprint=probe.target_fingerprint, wg_definition_safe=probe.wg_definition_safe, snapshot=lambda: host, assess=lambda *a: {'tools': False})
        with patch.object(installer, 'verify_owner'), patch.object(Path, 'exists', return_value=False), patch.object(installer, 'command') as command, patch.object(installer, 'mkdir') as mkdir:
            with self.assertRaisesRegex(installer.Blocked, 'mutable_host_conditions_changed'):
                installer.install_locked(request, ipaddress.ip_network(request['overlay_cidr']), fake_probe, SimpleNamespace(), hashlib.sha256(b'12345:fixture').hexdigest())
            command.assert_not_called()
            mkdir.assert_not_called()


class SshTests(unittest.TestCase):
    def test_installer_early_startup_and_tools(self):
        host = host_fixture()
        host['machine_hash'] = 'fixture'
        request = request_fixture()
        target = hashlib.sha256(b'12345:fixture').hexdigest()
        for missing, action, packages in ((False, 'install', False), (True, 'harden', False), (True, 'install', False)):
            request.update(action=action, install_packages=packages)
            host['tools']['wg-quick'] = not missing
            fake_probe = SimpleNamespace(source_fingerprint=probe.source_fingerprint, policy_fingerprint=probe.policy_fingerprint, target_fingerprint=probe.target_fingerprint, wg_definition_safe=probe.wg_definition_safe, snapshot=lambda: host, assess=probe.assess)
            with patch.object(installer.os, 'geteuid', return_value=0), patch.object(installer, 'verify_owner'), patch.object(installer, 'validate_request'), patch.object(Path, 'exists', return_value=False), patch.object(installer, 'ssh_startup', side_effect=installer.Blocked('startup_blocker')) as startup, patch.object(installer, 'mkdir') as mkdir, patch.object(installer, 'command') as command:
                with self.assertRaises(installer.Blocked): installer.install_locked(request, ipaddress.ip_network(POLICY['overlay_cidr']), fake_probe, SimpleNamespace(), target)
                self.assertEqual(startup.call_count, 0 if missing else 1)
                command.assert_not_called()
                mkdir.assert_not_called()
        with patch.object(installer, 'source_digest', return_value=request['approved_source_sha256']):
            request.update(action='harden', install_packages=True)
            with self.assertRaisesRegex(installer.Blocked, 'hardening_cannot'): installer.validate_request(request)
        bad = host_fixture()
        bad['ssh_startup']['stdout'] += 'DropInPaths=/fixture/foreign.conf\n'
        self.assertFalse(probe.assess(bad, POLICY['overlay_cidr'], '12345')['sshd_inventory'])

    def test_unrecorded_enabling_include_blocks_before_hardening_publication(self):
        request = hardening_evidence()
        files = {'/etc/ssh/sshd_config': b'Include /fixture/branch.conf\n', '/fixture/branch.conf': b'Match User root Address 198.51.100.0/24\nPasswordAuthentication=yes\n'}
        with patch.object(installer, 'ssh_startup', return_value=[]), patch.object(installer, 'public_read', side_effect=lambda name, _: files[name]), patch.object(installer.glob, 'glob', side_effect=lambda pattern: [pattern]), patch.object(installer.OwnedFiles, 'ssh_preimage') as previous:
            original = installer.conditional_authentication_safe
            with patch.object(installer, 'conditional_authentication_safe', side_effect=lambda path, reader: original(path, reader, lambda pattern: [pattern])):
                write = unittest.mock.Mock()
                with self.assertRaisesRegex(installer.Blocked, 'conditional_sshd'):
                    with scratch_ssh_writer(atomic=write) as ssh_writer:
                        installer.harden(request, ssh_writer)
                write.assert_not_called()
                previous.assert_not_called()

    def test_ssh_prepublication_failure_and_dangling_link_untouched(self):
        request = hardening_evidence()
        for previous in (None, b'old\n'):
            with patch.object(installer, 'conditional_authentication_safe'), patch.object(installer, 'ssh_startup', return_value=[]), patch.object(Path, 'exists', return_value=previous is not None), patch.object(Path, 'is_symlink', return_value=False), patch.object(installer, 'public_read', return_value=previous), patch.object(installer, 'restore_ssh') as restore, patch.object(installer, 'command') as command:
                with self.assertRaises(installer.Blocked):
                    with scratch_ssh_writer(atomic=lambda *args: (_ for _ in ()).throw(installer.AdminRejected('rejected_before_replace'))) as ssh_writer:
                        installer.harden(request, ssh_writer)
                restore.assert_not_called()
                command.assert_not_called()
        with tempfile.TemporaryDirectory() as directory:
            link = Path(directory) / 'dangling'
            link.symlink_to(Path(directory) / 'missing')
            with patch.object(admin, 'secure'), self.assertRaises(installer.Blocked):
                installer.public_read(link, admin)
            self.assertTrue(link.is_symlink())

    def test_postrename_ssh_receipt_restores_but_pending_equal_does_not(self):
        request = hardening_evidence()
        error = installer.AdminRejected('replaced_durability_uncertain')
        error.published = True
        with patch.object(installer, 'conditional_authentication_safe'), patch.object(installer, 'ssh_startup', return_value=[]), patch.object(Path, 'exists', return_value=False), patch.object(Path, 'is_symlink', return_value=False), patch.object(installer, 'restore_ssh') as restore:
            with self.assertRaisesRegex(installer.Blocked, 'restored'):
                with scratch_ssh_writer(atomic=lambda *args: (_ for _ in ()).throw(error)) as ssh_writer:
                    installer.harden(request, ssh_writer)
            restore.assert_called_once()
        with tempfile.TemporaryDirectory() as directory, patch.object(installer, 'mkdir'), patch.object(admin, 'secure'):
            path = Path(directory) / 'same'
            path.write_bytes(b'same')
            path.chmod(420)
            writer = installer.OwnedFiles(admin, {'pending': [str(path)], 'files': {}}, lambda: None)
            info = path.lstat()
            with patch.object(Path, 'lstat', return_value=SimpleNamespace(st_uid=0, st_mode=info.st_mode, st_nlink=1)):
                self.assertTrue(writer.write(str(path), b'same', 420))
            self.assertFalse(writer.published.get(str(path), False))

    def test_install_call_path_ephemeral_prerequisite_after_approval_and_caller_proof(self):
        for scenario in ('absent', 'protected', 'symlink', 'unsafe', 'foreign', 'syntax', 'caller', 'recipe', 'approval'):
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
                root = Path(directory)
                runtime = root / 'sshd'
                if scenario == 'symlink': runtime.symlink_to(root / 'unrelated')
                elif scenario in ('protected', 'unsafe', 'foreign'):
                    runtime.mkdir(mode=0o700 if scenario == 'unsafe' else 0o755)
                    runtime.chmod(0o700 if scenario == 'unsafe' else 0o755)
                host = host_fixture()
                host.update(machine_hash='fixture')
                host['sshd']['ok'] = False
                request = request_fixture()
                request['preflight'].update(owner_identity={'uid': 0, 'user': 'root'},
                    recovery_key_login=True, owner_nonroot_key_login=False)
                request['preflight']['ssh_context']['user'] = 'root'
                target = hashlib.sha256((request['droplet_id'] + ':fixture').encode()).hexdigest()
                request['approved_target_sha256'] = request['preflight']['target_sha256'] = target
                if scenario == 'approval': request['approved_source_sha256'] = '0' * 64
                startup = host['ssh_startup']['stdout']
                if scenario == 'recipe': startup = startup.replace('DropInPaths=', 'DropInPaths=/fixture/foreign')
                commands = []
                def command(argv, **kwargs):
                    commands.append(argv)
                    if argv[0] == '/usr/bin/systemctl': return SimpleNamespace(stdout=startup.encode())
                    self.assertEqual(argv, ['/usr/sbin/sshd', '-t'])
                    self.assertTrue(runtime.is_dir())
                    if scenario == 'syntax': raise installer.Blocked('actual_syntax_failed')
                    return SimpleNamespace(stdout=b'')
                original_lstat, original_resolve, original_read = Path.lstat, Path.resolve, Path.read_text
                def lstat(path):
                    info = original_lstat(path)
                    if path in (root, runtime):
                        return SimpleNamespace(st_mode=info.st_mode, st_uid=1 if scenario == 'foreign' and path == runtime else 0, st_gid=0)
                    return info
                stack.enter_context(patch.object(installer, 'Path', side_effect=lambda p: runtime if str(p) == '/run/sshd' else Path(p)))
                stack.enter_context(patch.object(Path, 'lstat', lstat))
                stack.enter_context(patch.object(Path, 'resolve', lambda p: Path('/fixture/console') if str(p).startswith('/proc/') else original_resolve(p)))
                stack.enter_context(patch.object(Path, 'read_text', lambda p: 'PPid:\t1\n' if str(p).startswith('/proc/') else original_read(p)))
                stack.enter_context(patch.object(installer, 'public_read', return_value=b'SSHD_OPTS=\n'))
                stack.enter_context(patch.object(installer.os, 'isatty', return_value=scenario != 'caller'))
                stack.enter_context(patch.object(installer.os, 'geteuid', return_value=0))
                stack.enter_context(patch.object(installer.pwd, 'getpwnam', return_value=SimpleNamespace(pw_uid=0)))
                stack.enter_context(patch.object(installer.pwd, 'getpwuid', return_value=SimpleNamespace(pw_name='root')))
                # Full collector is stubbed: never run even read-only host/metadata probes.
                snapshot = stack.enter_context(patch.object(probe, 'snapshot', return_value=host))
                fake_admin = SimpleNamespace(rollout_lock=lambda: nullcontext(), secure=lambda *a: None)
                stack.enter_context(patch.object(installer, 'module', side_effect=lambda name: probe if name == 'host-probe' else fake_admin))
                stack.enter_context(patch.object(installer, 'command', side_effect=command))
                mkdir = stack.enter_context(patch.object(installer, 'mkdir'))
                stack.enter_context(patch.object(admin, 'rollout_lock', side_effect=lambda *a: nullcontext()))
                publication = stack.enter_context(patch.object(installer, 'install_locked', return_value={'installed': True}))
                if scenario in ('absent', 'protected'):
                    self.assertTrue(installer.install(request)['installed'])
                    self.assertEqual(stat.S_IMODE(original_lstat(runtime).st_mode), 0o755)
                    publication.assert_called_once()
                    self.assertIn(['/usr/sbin/sshd', '-t'], commands)
                else:
                    with self.assertRaises(installer.Blocked): installer.install(request)
                    publication.assert_not_called()
                    mkdir.assert_not_called()
                    if scenario in ('caller', 'recipe', 'approval'):
                        self.assertFalse(runtime.exists())
                        self.assertNotIn(['/usr/sbin/sshd', '-t'], commands)
                self.assertLessEqual(snapshot.call_count, 1)

    def test_pending_equal_ssh_bytes_reload_and_root_override_restores(self):
        for override in (False, True):
            request, calls = (hardening_evidence(), [])

            def command(argv):
                calls.append(argv)
                if 'show' in argv:
                    return subprocess.CompletedProcess(argv, 0, stdout=b'active\n')
                raw = b'permitrootlogin no\npasswordauthentication no\nkbdinteractiveauthentication no\n'
                if override and any(('user=root,' in arg for arg in argv)):
                    raw = raw.replace(b'permitrootlogin no', b'permitrootlogin yes')
                return subprocess.CompletedProcess(argv, 0, stdout=raw)
            with patch.object(installer, 'ssh_startup', return_value=[]), patch.object(installer, 'public_read', return_value=b'PermitRootLogin no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n'), patch.object(Path, 'exists', return_value=True), patch.object(installer, 'command', side_effect=command), patch.object(installer, 'restore_ssh') as restore:
                if override:
                    with self.assertRaisesRegex(installer.Blocked, 'restored'):
                        with scratch_ssh_writer(atomic=lambda *args: True) as ssh_writer:
                            installer.harden(request, ssh_writer)
                    restore.assert_called_once()
                else:
                    with scratch_ssh_writer(atomic=lambda *args: True) as ssh_writer:
                        installer.harden(request, ssh_writer)
                    self.assertTrue(any(('reload' in call for call in calls)))
                    self.assertEqual(sum((any(('user=root,' in arg for arg in call)) for call in calls)), 4)

    def test_duplicate_hardening_contexts_do_not_replace_identities(self):
        request = hardening_evidence()
        request['hardening_evidence']['match_contexts'] = [request['hardening_evidence']['match_contexts'][0]] * 4
        with self.assertRaisesRegex(installer.Blocked, 'distinct_identity'):
            with scratch_ssh_writer() as ssh_writer:
                installer.harden(request, ssh_writer)

    def test_main_rejections_and_ssh_failures_preserve_healthy_tunnel(self):
        for error in (installer.Blocked("evidence_rejected"), installer.AdminRejected("unsafe_file")):
            with patch.object(installer.sys, "argv", ["install", "fixture"]), patch.object(installer.os, "geteuid", return_value=0), patch.object(Path, "read_bytes", return_value=b"{}"), patch.object(installer, "install", side_effect=error), patch.object(installer, "command") as command, patch.object(installer.sys, "stdout", io.StringIO()) as output:
                self.assertEqual(isolated_main(installer), 1)
                self.assertNotIn("unsafe_file", output.getvalue())
                command.assert_not_called()
        with patch.object(installer.sys, "argv", ["install", "fixture"]), patch.object(installer.os, "geteuid", return_value=0), patch.object(Path, "read_bytes", return_value=b"{}"), patch.object(installer, "install", side_effect=installer.AdminRejected("unsafe_file")), patch.object(installer, "command") as command, patch.object(installer.sys, "stdout", io.StringIO()):
            self.assertEqual(isolated_main(installer), 1)
            command.assert_not_called()

    def test_bootstrap_active_only_ssh_reload(self):
        source = (installer.HOST.parent / "cloud-init.yaml.tmpl").read_text()
        start = source.index('      ssh_state="')
        end = source.index("      esac", start) + len("      esac")
        script = "\n".join(line[6:] for line in source[start:end].splitlines())
        stub = '''systemctl() {
case "$1" in
show) test "$STATE" != query-failed || return 1; printf '%s\\n' "$STATE" ;;
reload) printf 'RELOAD\\n'; test "$RELOAD_FAIL" = no ;;
*) return 99 ;;
esac
}
'''
        for state, failure, code, reload in (("inactive", "no", 0, False), ("active", "no", 0, True), ("active", "yes", 1, True), ("failed", "no", 1, False), ("query-failed", "no", 1, False)):
            result = subprocess.run(["/bin/sh", "-eu", "-c", stub + script], env={"STATE": state, "RELOAD_FAIL": failure}, capture_output=True, timeout=3)
            self.assertEqual(result.returncode, code)
            self.assertEqual(b"RELOAD" in result.stdout, reload)
        self.assertNotIn("groups: []", source)

    def test_hardening_pending_and_validation_failure(self):
        request = request_fixture()
        with self.assertRaisesRegex(installer.Blocked, 'pending'):
            with scratch_ssh_writer() as ssh_writer:
                installer.harden(request, ssh_writer)
        request['hardening_evidence'] = {'timestamp': datetime.datetime.now(datetime.timezone.utc).isoformat(), 'owner_nonroot_key_login': True, 'admin_fresh_key_login': True, 'site_deployments': [True, True], **{k + '_sha256': request['approved_' + k + '_sha256'] for k in ('source', 'inputs', 'target')}, 'owner_user': 'fixture-owner', 'site_users': ['fixture-site-a', 'fixture-site-b'], 'match_contexts': [{'user': user, 'host': 'fixture', 'addr': '192.0.2.1', 'laddr': '192.0.2.2', 'lport': '22'} for user in ('fixture-owner', 'latchlane-admin', 'fixture-site-a', 'fixture-site-b')]}
        with patch.object(installer, 'ssh_startup', return_value=[]), patch.object(installer, 'public_read', return_value=b'previous\n'), patch.object(Path, 'exists', return_value=True), patch.object(installer, 'restore_ssh') as restore, patch.object(installer, 'command', side_effect=installer.Blocked('validation')):
            with self.assertRaisesRegex(installer.Blocked, 'restored'):
                with scratch_ssh_writer(atomic=lambda *args: True) as ssh_writer:
                    installer.harden(request, ssh_writer)
            restore.assert_called_once()

    def test_ssh_reload_failure_restores_only_owned_dropin(self):
        request = request_fixture()
        request['hardening_evidence'] = {'timestamp': datetime.datetime.now(datetime.timezone.utc).isoformat(), 'owner_nonroot_key_login': True, 'admin_fresh_key_login': True, 'site_deployments': [True, True], **{k + '_sha256': request['approved_' + k + '_sha256'] for k in ('source', 'inputs', 'target')}, 'owner_user': 'fixture-owner', 'site_users': ['fixture-site-a', 'fixture-site-b'], 'match_contexts': [{'user': user, 'host': 'fixture', 'addr': '192.0.2.1', 'laddr': '192.0.2.2', 'lport': '22'} for user in ('fixture-owner', 'latchlane-admin', 'fixture-site-a', 'fixture-site-b')]}

        class Result:
            stdout = b'permitrootlogin no\npasswordauthentication no\nkbdinteractiveauthentication no\n'

        def command(argv):
            if 'reload' in argv:
                raise installer.Blocked('reload_failed')
            return Result()
        with patch.object(installer, 'ssh_startup', return_value=[]), patch.object(installer, 'public_read', return_value=b'previous\n'), patch.object(Path, 'exists', return_value=True), patch.object(installer, 'restore_ssh') as restore, patch.object(installer, 'command', side_effect=command):
            with self.assertRaisesRegex(installer.Blocked, 'restored'):
                with scratch_ssh_writer(atomic=lambda *args: True) as ssh_writer:
                    installer.harden(request, ssh_writer)
            restore.assert_called_once()

    def test_ssh_preimage_survives_interruption_and_failed_retry(self):
        path = '/etc/ssh/sshd_config.d/00-latchlane.conf'
        raw = b'PermitRootLogin no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n'
        for previous in (None, b'# previous approved SSH policy\n'):
            with self.subTest(previous_present=previous is not None), ExitStack() as stack:
                files = {} if previous is None else {path: previous}
                journal = {'target_sha256': '1' * 64, 'files': {}, 'pending': []}
                durable = []
                stack.enter_context(patch.object(installer, 'mkdir'))
                stack.enter_context(patch.object(installer, 'durable_directory'))
                stack.enter_context(patch.object(installer, 'durable_file'))
                stack.enter_context(patch.object(installer, 'public_read', side_effect=lambda name, _: files.get(str(name), b'')))
                stack.enter_context(patch.object(installer.os.path, 'lexists', side_effect=lambda name: str(name) in files))
                stack.enter_context(patch.object(Path, 'exists', lambda name: str(name) in files))
                stack.enter_context(patch.object(Path, 'is_symlink', return_value=False))
                stack.enter_context(patch.object(Path, 'lstat', return_value=SimpleNamespace(st_uid=0, st_mode=0o100644, st_nlink=1)))
                stack.enter_context(patch.object(Path, 'unlink', lambda name, **kw: files.pop(str(name), None)))
                fake_admin = SimpleNamespace(rollout_lock=lambda: nullcontext(), secure=lambda *a: None, atomic=lambda name, content, mode=0o600, **kwargs: files.__setitem__(name, content))
                def persist(): durable.append(copy.deepcopy(journal))
                writer = installer.OwnedFiles(fake_admin, journal, persist)
                self.assertEqual(writer.ssh_preimage(path, raw), previous)
                self.assertIn(path, journal['pending'])
                self.assertTrue(durable[-1]['ssh_attempts'][path])
                writer.write(path, raw, 0o644)
                # Crash after rename, before validation/completion; only durable evidence survives.
                journal = copy.deepcopy(durable[-1])
                retry = installer.OwnedFiles(fake_admin, journal, persist)
                stack.enter_context(patch.object(installer, 'ssh_startup', return_value=[]))
                stack.enter_context(patch.object(installer, 'validate_request'))
                stack.enter_context(patch.object(installer, 'reload_ssh'))
                calls = []
                def validate(argv):
                    calls.append(argv)
                    if len(calls) == 1: raise installer.Blocked('validation_failed')
                    return SimpleNamespace(stdout=b'')
                stack.enter_context(patch.object(installer, 'command', side_effect=validate))
                with self.assertRaisesRegex(installer.Blocked, 'restored'):
                    installer.harden(hardening_evidence(), retry)
                self.assertEqual(files.get(path), previous)
                self.assertIn(path, journal['ssh_attempts'])
                # Success rerun retains preimage through second-session acceptance.
                settings = b'permitrootlogin no\npasswordauthentication no\nkbdinteractiveauthentication no\n'
                stack.enter_context(patch.object(installer, 'command', return_value=SimpleNamespace(stdout=settings)))
                installer.harden(hardening_evidence(), retry)
                self.assertEqual(files[path], raw)
                self.assertIn(path, journal['ssh_attempts'])

    def test_unknown_pending_ssh_preimage_blocks_without_publication(self):
        path = '/etc/ssh/sshd_config.d/10-latchlane-admin.conf'
        fake_admin = SimpleNamespace(atomic=lambda *a: self.fail('unexpected publication'))
        writer = installer.OwnedFiles(fake_admin, {'pending': [path], 'files': {}, 'target_sha256': '1' * 64}, lambda: self.fail('unexpected journal write'))
        with patch.object(installer.os.path, 'lexists', return_value=True), patch.object(installer, 'public_read', return_value=b'pending'):
            with self.assertRaisesRegex(installer.Blocked, 'owner_recovery'):
                writer.ssh_preimage(path, b'pending')

    def test_startup_identity_matches_service_and_inactive_console(self):
        fields = {'FragmentPath': '/usr/lib/systemd/system/ssh.service', 'DropInPaths': '', 'Environment': '',
                  'EnvironmentFiles': '/etc/default/ssh (ignore_errors=yes)', 'ActiveState': 'active', 'MainPID': '123',
                  'ExecStart': '{ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D $SSHD_OPTS ; ignore_errors=no ; }'}
        def output(): return SimpleNamespace(stdout=('\n'.join(k+'='+v for k,v in fields.items())).encode())
        with patch.object(installer, 'command', side_effect=lambda *a: output()), patch.object(installer, 'public_read', return_value=b'SSHD_OPTS=\n'), patch.object(installer.os, 'getpid', return_value=123), patch.object(Path, 'resolve', return_value=Path('/usr/sbin/sshd')), patch.object(Path, 'read_bytes', return_value=b'/usr/sbin/sshd\0-D\0'):
            self.assertIsNone(installer.ssh_startup())
            with patch.object(Path, 'read_bytes', return_value=b'/usr/sbin/sshd\0-D\0-o\0PasswordAuthentication=yes\0'):
                with self.assertRaises(installer.Blocked): installer.ssh_startup()
            fields.update(ActiveState='inactive', MainPID='0')
            with patch.object(installer.os, 'isatty', return_value=False):
                with self.assertRaisesRegex(installer.Blocked, 'console'): installer.ssh_startup()
            with patch.object(installer.os, 'isatty', return_value=True), patch.object(Path, 'resolve', return_value=Path('/fixture/console')), patch.object(Path, 'read_text', return_value='PPid:\t1\n'):
                self.assertIsNone(installer.ssh_startup())

    def test_siblings_and_parent_restore_scope_nested_include_inherits(self):
        files = {'/fixture/root': b'Include /fixture/*.conf\nPermitRootLogin=yes\n',
                 '/fixture/00.conf': b'PermitRootLogin no\nPasswordAuthentication no\n',
                 '/fixture/10.conf': b'Match User latchlane-admin\nAuthorizedKeysFile /etc/latchlane-ssh/authorized_keys\nMatch all\n',
                 '/fixture/50.conf': b'PasswordAuthentication yes\n'}
        expand = lambda pattern: sorted(name for name in files if name.endswith('.conf')) if '*' in pattern else [pattern]
        installer.conditional_authentication_safe('/fixture/root', files.__getitem__, expand)
        for directive in ('PermitRootLogin=yes', 'PasswordAuthentication = yes', 'ChallengeResponseAuthentication yes'):
            files['/fixture/root'] = b'Match User root\nInclude /fixture/nested\n'
            files['/fixture/nested'] = b'Include /fixture/auth\n'
            files['/fixture/auth'] = directive.encode()
            with self.assertRaises(installer.Blocked):
                installer.conditional_authentication_safe('/fixture/root', files.__getitem__, expand)

    def test_non_utf8_audit_restores_previous_bytes_and_mode_after_publication(self):
        path = Path('/etc/ssh/sshd_config.d/10-latchlane-admin.conf')
        previous, candidate = b'# previous public settings\n', b'# candidate public settings\n'
        for noop, previous_mode in ((False, 0o600), (False, 0o644), (True, 0o644)):
            old = candidate if noop else previous
            with scratch_ssh_writer(previous=old, previous_mode=previous_mode) as writer, patch.object(installer, 'command') as command, patch.object(installer, 'reload_ssh') as reload:
                def audit():
                    self.assertEqual(installer.public_read(str(path), None), candidate)
                    installer.conditional_authentication_safe('/fixture/sshd_config', lambda name: b'# non UTF-8 comment \xff\n', routine=True)
                with self.assertRaisesRegex(installer.Blocked, 'not_published' if noop else 'restored'):
                    installer.publish_ssh({}, writer, path, candidate, audit)
                self.assertEqual(installer.public_read(str(path), None), old)
                self.assertEqual(stat.S_IMODE(path.lstat().st_mode), previous_mode)
                self.assertEqual(reload.call_count, 0 if noop else 1)
                self.assertEqual(command.call_args.args[0], ['/usr/sbin/sshd', '-t'])

    def test_ssh_environment_keeps_owner_context_without_cloud_token(self):
        raw = b'1002\nfixture-owner\n192.0.2.1 10000 192.0.2.2 22\nfull\n' + json.dumps({'admin': {'present': False}, 'probe_uid': 0}).encode()
        with patch.dict(os.environ, {'DIGITALOCEAN_TOKEN': 'synthetic', 'SSH_AUTH_SOCK': '/fixture/agent', 'OWNER_CONTEXT': 'synthetic'}), patch.object(preflight.subprocess, 'run', return_value=SimpleNamespace(returncode=0, stdout=raw)) as child:
            self.assertTrue(preflight.host_probe('fixture')['owner_nonroot_key_login'])
        env = child.call_args.kwargs['env']
        self.assertNotIn('DIGITALOCEAN_TOKEN', env)
        self.assertEqual(env['SSH_AUTH_SOCK'], '/fixture/agent')
        self.assertEqual(env['OWNER_CONTEXT'], 'synthetic')
        self.assertNotIn('/dev/null', child.call_args.args[0])

    def test_stock_and_unknown_serving_recipes(self):
        fields = {'FragmentPath': '/usr/lib/systemd/system/ssh.service', 'DropInPaths': '', 'Environment': '',
                  'EnvironmentFiles': '/etc/default/ssh (ignore_errors=yes)', 'ActiveState': 'active', 'MainPID': '123',
                  'ExecStart': '{ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D $SSHD_OPTS ; ignore_errors=no ; }'}
        self.assertIsNone(installer.stock_ssh_recipe(fields, 'SSHD_OPTS=\n', ['/usr/sbin/sshd', '-D'], True))
        self.assertIsNone(installer.stock_ssh_recipe({**fields, 'ActiveState': 'inactive', 'MainPID': '0'}, 'SSHD_OPTS=""\n'))
        for options, argv, serving in (('SSHD_OPTS="-o PasswordAuthentication=yes"', ['/usr/sbin/sshd', '-D'], True), ('SSHD_OPTS=', ['/usr/sbin/sshd', '-D', '-f', '/fixture/alternate'], True), ('SSHD_OPTS=', ['/usr/sbin/sshd', '-D'], False)):
            with self.assertRaises(installer.Blocked): installer.stock_ssh_recipe(fields, options, argv, serving)
        for key, value in (('DropInPaths', '/fixture/override'), ('ExecStart', '/fixture/daemon')):
            with self.assertRaises(installer.Blocked): installer.stock_ssh_recipe({**fields, key: value}, 'SSHD_OPTS=', ['/usr/sbin/sshd', '-D'], True)

    def test_account_dropin_interruption_restores_its_own_preimage(self):
        path = '/etc/ssh/sshd_config.d/10-latchlane-admin.conf'
        raw = b'Match User latchlane-admin\n    AuthorizedKeysFile /etc/latchlane-ssh/authorized_keys\nMatch all\n'
        for previous in (None, b'# previous account drop-in\n'):
            files = {} if previous is None else {path: previous}
            journal = {'pending': [], 'files': {}, 'target_sha256': '1' * 64}
            durable = []
            def persist(): durable.append(copy.deepcopy(journal))
            fake_admin = SimpleNamespace(rollout_lock=lambda: nullcontext(), secure=lambda *a: None, atomic=lambda name, content, mode=0o600, **kwargs: files.__setitem__(name, content))
            with patch.object(installer, 'durable_directory'), patch.object(installer, 'durable_file'), patch.object(installer, 'mkdir'), patch.object(installer, 'public_read', side_effect=lambda name, _: files.get(str(name), b'')), patch.object(installer.os.path, 'lexists', side_effect=lambda name: str(name) in files), patch.object(Path, 'exists', lambda name: str(name) in files), patch.object(Path, 'is_symlink', return_value=False), patch.object(Path, 'lstat', return_value=SimpleNamespace(st_uid=0, st_mode=0o100644, st_nlink=1)), patch.object(Path, 'unlink', lambda name, **kw: files.pop(str(name), None)), patch.object(installer, 'command'), patch.object(installer, 'reload_ssh'):
                writer = installer.OwnedFiles(fake_admin, journal, persist)
                writer.ssh_preimage(path, raw)
                writer.write(path, raw, 0o644)
                journal = copy.deepcopy(durable[-1])
                retry = installer.OwnedFiles(fake_admin, journal, persist)
                recovered = retry.ssh_preimage(path, raw)
                self.assertEqual(recovered, previous)
                retry.write(path, raw, 0o644)
                self.assertTrue(retry.published.get(str(path), False))
                installer.restore_ssh(Path(path), recovered, retry)
                self.assertEqual(files.get(path), previous)
                files[path] = b'# unrelated owner edit\n'
                with self.assertRaisesRegex(installer.Blocked, 'owner_recovery'):
                    retry.ssh_preimage(path, raw)
                self.assertEqual(files[path], b'# unrelated owner edit\n')
                with self.assertRaisesRegex(installer.Blocked, 'owner_recovery'):
                    retry.write(path, raw, 0o644)
                self.assertEqual(files[path], b'# unrelated owner edit\n')


class SSH(unittest.TestCase):
    def parse(self, config, context=None):
        binary = shutil.which('sshd') or '/usr/sbin/sshd'
        self.assertTrue(Path(binary).is_file(), 'isolated OpenSSH parser required')
        argv = [binary, '-G', '-T', '-f', str(config)]
        if context:
            argv += ['-C', ','.join(k + '=' + v for k, v in context.items())]
        result = subprocess.run(argv, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0, 'scratch sshd configuration rejected')
        return result.stdout.decode().splitlines()

    def test_actual_global_policy_required_even_when_every_recorded_context_passes(self):
        request = hardening_evidence()
        raw = b'PermitRootLogin no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n'
        with tempfile.TemporaryDirectory() as directory:
            config, dropin = (Path(directory) / 'sshd_config', Path(directory) / '00.conf')
            config.write_text('PermitRootLogin yes\nPasswordAuthentication yes\nKbdInteractiveAuthentication yes\nMatch Address 192.0.2.0/24\n' + raw.decode())
            installer.conditional_authentication_safe(str(config), lambda p: Path(p).read_bytes())
            for context in installer.hardening_contexts(request):
                settings = self.parse(config, context)
                self.assertIn('permitrootlogin no', settings)
            self.assertIn('permitrootlogin yes', self.parse(config))
            for included in (False, True):
                if included:
                    config.write_text('Include ' + str(dropin) + '\n')
                calls = []

                def command(argv):
                    self.assertEqual(argv[0], '/usr/sbin/sshd')
                    calls.append(argv)
                    context = None
                    if '-C' in argv:
                        context = dict((item.split('=', 1) for item in argv[-1].split(',')))
                    return SimpleNamespace(stdout=('\n'.join(self.parse(config, context)) + '\n').encode())

                def write(path, value, mode):
                    dropin.write_bytes(value)
                    return True

                def read(path, unused):
                    return config.read_bytes() if path == '/etc/ssh/sshd_config' else Path(path).read_bytes()
                with patch.object(installer, 'ssh_startup', return_value=[]), patch.object(installer, 'validate_request'), patch.object(installer, 'public_read', side_effect=read), patch.object(installer, 'command', side_effect=command), patch.object(installer, 'restore_ssh') as restore, patch.object(installer, 'reload_ssh') as reload:
                    if included:
                        with scratch_ssh_writer(atomic=write) as ssh_writer:
                            installer.harden(request, ssh_writer)
                        reload.assert_called_once()
                        restore.assert_not_called()
                    else:
                        with self.assertRaisesRegex(installer.Blocked, 'restored'):
                            with scratch_ssh_writer(atomic=write) as ssh_writer:
                                installer.harden(request, ssh_writer)
                        reload.assert_not_called()
                        restore.assert_called_once()
                    self.assertIn(['/usr/sbin/sshd', '-T'], calls)

    def test_actual_admin_match_excludes_lookup_ca_and_other_methods_only_for_admin(self):
        source = ast.parse((HOST / 'install-host.py').read_text())
        raw = next(node.value.value for node in ast.walk(source) if isinstance(node, ast.Assign)
                   and any(isinstance(target, ast.Name) and target.id == 'account_ssh' for target in node.targets))
        context = request_fixture()['preflight']['ssh_context']
        global_policy = ('AuthorizedKeysCommand /usr/bin/false\nAuthorizedKeysCommandUser root\n'
                         'TrustedUserCAKeys /dev/null\nPasswordAuthentication yes\n')
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / 'sshd_config'
            config.write_bytes(global_policy.encode() + raw)
            settings = self.parse(config, {**context, 'user': 'latchlane-admin'})
            self.assertTrue(installer.admin_ssh_policy(settings))
            owner = self.parse(config, context)
            self.assertIn('authorizedkeyscommand /usr/bin/false', owner)
            self.assertIn('trustedusercakeys /dev/null', owner)
            self.assertIn('passwordauthentication yes', owner)
            for bad in ('authorizedkeyscommand /usr/bin/false', 'trustedusercakeys /dev/null',
                        'authenticationmethods any', 'pubkeyauthentication no'):
                field = bad.split()[0]
                self.assertFalse(installer.admin_ssh_policy([line for line in settings if not line.startswith(field + ' ')] + [bad]))
            # A prior foreign Match wins; effective verification must reject it.
            config.write_bytes(global_policy.encode() + b'Match User latchlane-admin\nAuthorizedKeysCommand /usr/bin/false\nMatch all\n' + raw)
            self.assertFalse(installer.admin_ssh_policy(self.parse(config, {**context, 'user': 'latchlane-admin'})))
            config.write_bytes(global_policy.encode() + b'Match Address 198.51.100.0/24\nAuthorizedKeysCommand /usr/bin/false\nMatch all\n' + raw)
            self.assertTrue(installer.admin_ssh_policy(self.parse(config, {**context, 'user': 'latchlane-admin'})))
            with self.assertRaisesRegex(installer.Blocked, 'conditional_admin'):
                installer.conditional_authentication_safe(str(config), lambda p: Path(p).read_bytes(), routine=True)
            config.write_bytes(global_policy.encode() + b'Match Address 198.51.100.0/24\nAuthorizedKeysFile /ETC/latchlane-ssh/authorized_keys\nMatch all\n' + raw)
            with self.assertRaisesRegex(installer.Blocked, 'conditional_admin'):
                installer.conditional_authentication_safe(str(config), lambda p: Path(p).read_bytes(), routine=True)
            config.write_bytes(global_policy.encode() + b'Match User fixture-site-a,fixture-site-b\nAuthorizedKeysCommand /usr/bin/false\nMatch all\n' + raw)
            installer.conditional_authentication_safe(str(config), lambda p: Path(p).read_bytes(), routine=True)

    def test_completed_publication_mode_repair_failure_restores_current_state(self):
        for canonical in ('/etc/ssh/sshd_config.d/00-latchlane.conf', '/etc/ssh/sshd_config.d/10-latchlane-admin.conf'):
            with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
                scratch = Path(directory) / 'dropin'
                raw = b'PermitRootLogin no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n'
                scratch.write_bytes(raw)
                scratch.chmod(0o600)
                journal = {'pending': [], 'files': {}, 'target_sha256': '1' * 64,
                           'ssh_attempts': {canonical: {'target_sha256': '1' * 64,
                            'intended_sha256': hashlib.sha256(raw).hexdigest(), 'previous': None}}}
                real_path, real_lexists = Path, os.path.lexists
                class MappedPath:
                    parent = scratch.parent
                    name = "00-latchlane.conf"
                    def __str__(self): return canonical
                    def exists(self): return scratch.exists()
                    def is_symlink(self): return scratch.is_symlink()
                    def lstat(self):
                        info = scratch.lstat()
                        return SimpleNamespace(st_mode=info.st_mode, st_uid=0, st_nlink=1)
                    def unlink(self, **kwargs): scratch.unlink(**kwargs)
                stack.enter_context(patch.object(installer, 'Path', side_effect=lambda p: MappedPath() if str(p) == canonical else real_path(p)))
                stack.enter_context(patch.object(installer.os.path, 'lexists', side_effect=lambda p: real_lexists(scratch if str(p) == canonical else p)))
                stack.enter_context(patch.object(installer, 'public_read', side_effect=lambda *a: scratch.read_bytes()))
                stack.enter_context(patch.object(installer, 'mkdir'))
                # Only ownership is synthetic; renames, modes and fsync are scratch IO.
                stack.enter_context(patch.object(admin, 'secure'))
                fake_admin = SimpleNamespace(rollout_lock=lambda: nullcontext(), secure=lambda *a: None,
                    atomic=lambda path, value, mode=0o600, **kwargs: admin.atomic(str(scratch), value, mode, **kwargs))
                writer = installer.OwnedFiles(fake_admin, journal, lambda: None)
                # A crash after recording intent but before write must retain the
                # new attempt's current preimage, including its current mode.
                self.assertEqual(writer.ssh_preimage(canonical, raw), raw)
                self.assertIn(canonical, journal['pending'])
                writer = installer.OwnedFiles(fake_admin, journal, lambda: None)
                if canonical.endswith('00-latchlane.conf'):
                    stack.enter_context(patch.object(installer, 'ssh_startup', return_value=[]))
                    stack.enter_context(patch.object(installer, 'conditional_authentication_safe'))
                    stack.enter_context(patch.object(installer, 'validate_request'))
                    stack.enter_context(patch.object(installer, 'command', return_value=SimpleNamespace(stdout=b'permitrootlogin no\npasswordauthentication no\nkbdinteractiveauthentication no\n')))
                    stack.enter_context(patch.object(installer, 'reload_ssh', side_effect=[installer.Blocked('reload_failed'), None]))
                    with self.assertRaisesRegex(installer.Blocked, 'restored'):
                        installer.harden(hardening_evidence(), writer)
                else:
                    previous = writer.ssh_preimage(canonical, raw)
                    writer.write(canonical, raw, 0o644)
                    stack.enter_context(patch.object(installer, 'command'))
                    stack.enter_context(patch.object(installer, 'reload_ssh'))
                    installer.restore_ssh(MappedPath(), previous, writer)
                self.assertEqual(scratch.read_bytes(), raw)
                self.assertEqual(stat.S_IMODE(scratch.lstat().st_mode), 0o600)
                self.assertIn(canonical, journal['pending'])

    def test_absent_rollback_directory_fsync_precedes_validation_and_failure_stays_pending(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'dropin'
            for failed in (False, True):
                path.write_bytes(b'candidate')
                events = []
                original = os.fsync
                def fsync(fd):
                    self.assertTrue(stat.S_ISDIR(os.fstat(fd).st_mode))
                    events.append('fsync')
                    if failed: raise OSError('fixture')
                    original(fd)
                journal = {'pending': [str(path)], 'ssh_attempts': {str(path): {'intended_sha256': hashlib.sha256(b'candidate').hexdigest()}}}
                writer = installer.OwnedFiles(None, journal, lambda: None)
                with patch.object(installer, 'public_read', return_value=b'candidate'), patch.object(installer.os, 'fsync', side_effect=fsync), patch.object(installer, 'command', side_effect=lambda *a: events.append('validate')), patch.object(installer, 'reload_ssh', side_effect=lambda: events.append('reload')):
                    if failed:
                        with self.assertRaises(OSError): installer.restore_ssh(path, None, writer)
                    else:
                        installer.restore_ssh(path, None, writer)
                self.assertFalse(path.exists())
                self.assertIn(str(path), journal['pending'])
                self.assertEqual(events, ['fsync'] if failed else ['fsync', 'validate', 'reload'])


class PrivateSshRollback(unittest.TestCase):
    def test_real_metadata_atomic_restores_private_preimage(self):
        from support import root_metadata
        for failure in ('none', 'foreign', 'fsync'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
                root = Path(directory)
                path = root / 'dropin'
                previous, candidate = b'previous protected policy\n', b'candidate policy\n'
                path.write_bytes(candidate if failure != 'foreign' else b'foreign edit\n')
                path.chmod(0o644)
                real_lstat = os.lstat
                def metadata(name, *args, **kwargs):
                    info = real_lstat(name, *args, **kwargs)
                    # Only uid and writable ancestors are simulated; actual file
                    # mode, kind, link count and nofollow checks stay enforced.
                    mode = info.st_mode if str(name).startswith(str(root)) else info.st_mode & ~0o022
                    return root_metadata(info, mode)
                stack.enter_context(patch.object(admin.os, 'lstat', side_effect=metadata))
                stack.enter_context(patch.object(Path, 'lstat', lambda p: metadata(str(p))))
                writer = SimpleNamespace(admin=admin, journal={'ssh_attempts': {str(path): {
                    'intended_sha256': hashlib.sha256(candidate).hexdigest(), 'previous_mode': 0o600}}})
                command = stack.enter_context(patch.object(installer, 'command'))
                reload = stack.enter_context(patch.object(installer, 'reload_ssh'))
                if failure == 'fsync':
                    stack.enter_context(patch.object(admin.os, 'fsync', side_effect=OSError('scratch failure')))
                if failure == 'none':
                    # Default private CONFIG/ROLLOUT policy still rejects 0644.
                    with self.assertRaisesRegex(admin.Rejected, 'unsafe_privileged_file'):
                        admin.atomic(str(path), previous)
                    installer.restore_ssh(path, previous, writer)
                    self.assertEqual(path.read_bytes(), previous)
                    self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                    command.assert_called_once_with(['/usr/sbin/sshd', '-t'])
                    reload.assert_called_once()
                else:
                    with self.assertRaises((installer.Blocked, admin.Rejected)):
                        installer.restore_ssh(path, previous, writer)
                    self.assertEqual(path.read_bytes(), b'foreign edit\n' if failure == 'foreign' else candidate)
                    command.assert_not_called()
                    reload.assert_not_called()
