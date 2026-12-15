"""Offline behavior controls; privileged guest gates remain separate."""

import boot_support as boot
import guest_support as guest
import json
import os
import subprocess
import unittest
from boot_support import require_boot_policy
from support import HOST, host_fixture, installer, preflight
from types import SimpleNamespace
from unittest.mock import patch


class GuestConnections(unittest.TestCase):

    def test_fresh_public_key_ssh_argv_and_boot_health(self):
        response = SimpleNamespace(returncode=0, stdout=b'1002\nfixture-owner\n192.0.2.1 1234 192.0.2.2 22\nfull\n' + json.dumps({**host_fixture(), 'probe_uid': 0}).encode())
        with patch.object(preflight.subprocess, 'run', return_value=response) as run:
            self.assertTrue(preflight.host_probe('fixture')['owner_nonroot_key_login'])
            argv = run.call_args.args[0]
        for option in ('ControlMaster=no', 'ControlPath=none', 'ControlPersist=no', 'PreferredAuthentications=publickey', 'GSSAPIAuthentication=no', 'HostbasedAuthentication=no', 'StrictHostKeyChecking=yes'):
            self.assertIn(option, argv)
        with patch.object(boot, 'call', return_value=SimpleNamespace(stdout=b'')) as call:
            boot.ssh('fixture-trust', 'fixture-owner', 'fixture-key', 'true')
            boot_argv = call.call_args.args[0]
        for option in ('ControlPath=none', 'PreferredAuthentications=publickey', 'IdentitiesOnly=yes'):
            self.assertIn(option, boot_argv)
        # ssh -G evaluates only local configuration; it never opens a connection.
        options = argv[1:argv.index('--')]
        effective = subprocess.run(['/usr/bin/ssh', '-G', '-F', '/dev/null', '-l', 'fixture-owner', '-o', 'UserKnownHostsFile=/dev/null', '-o', 'IdentityFile=none', *options, 'fixture.invalid'], capture_output=True, timeout=3, check=True).stdout.decode().splitlines()
        for line in ('controlmaster false', 'preferredauthentications publickey', 'gssapiauthentication no', 'hostbasedauthentication no', 'stricthostkeychecking true'):
            self.assertTrue(line in effective, "local SSH configuration lost a required authentication constraint")
        self.assertFalse(any(line.startswith("controlpath ") and line != "controlpath none" for line in effective))

        healthy = {'table_present': True, 'interface_present': False, 'rollout': 'unconfigured'}
        require_boot_policy(json.dumps(healthy))
        for value in (False, None, 'unknown', 1):
            with self.assertRaises(AssertionError): require_boot_policy(json.dumps({**healthy, 'table_present': value}))


class GuestContractsTests(unittest.TestCase):
    def test_runner_provenance_fails_before_fixture_effects(self):
        fake = SimpleNamespace(Blocked=installer.Blocked, command=lambda _: SimpleNamespace(stdout=b'active'), ssh_startup=lambda: (_ for _ in ()).throw(installer.Blocked('unknown_serving_sshd')))
        with self.assertRaisesRegex(RuntimeError, 'owner SSH'): guest.require_runner_provenance(fake)
        source = (HOST / 'tests/test_host_integration.py').read_text()
        self.assertLess(source.index('require_runner_provenance(load('), source.index('cls.tmp ='))

    def test_boot_root_material_policy(self):
        owner, routine = 'ssh-ed25519 owner', 'ssh-ed25519 routine'
        # cloud-init's default command shape, with synthetic account names.
        forced = (r'''command="echo 'Please login as the user \"fixture-owner\" rather than the user \"root\".';'''
                  r'echo;sleep 10;exit 142"')
        flags = 'no-port-forwarding,no-agent-forwarding,no-X11-forwarding'
        boot.require_account_keys(owner, routine, owner, routine, '')
        boot.require_account_keys(owner, routine, owner, routine, 'command="disabled" ' + owner)
        for options in (flags + ',' + forced, forced + ',' + flags,
                        'no-port-forwarding,' + forced + ',no-agent-forwarding,no-X11-forwarding',
                        r'command="echo \\disabled"'):
            boot.require_account_keys(owner, routine, owner, routine, options + ' ' + owner)
        for root in (owner, routine, 'command="disabled" ' + routine,
                     flags + ' ' + owner, flags + ',' + forced + ' ' + routine,
                     flags + ',' + forced + ' ssh-ed25519 unexpected',
                     flags + ',' + forced + ' ssh-rsa owner',
                     flags + ',' + forced + ' ' + owner + '\n' + routine,
                     'command="unterminated ' + owner,
                     r'command="escaped closing quote\" ' + owner,
                     'command="unescaped "quote"" ' + owner,
                     'command="empty escape\\\n" ' + owner,
                     flags + ',' + forced + ',no-pty ' + owner,
                     forced + ',' + forced + ' ' + owner):
            with self.assertRaises(AssertionError): boot.require_account_keys(owner, routine, owner, routine, root)

    def test_fixture_sessions_are_fresh_and_key_only(self):
        with patch.object(guest, 'call', return_value=SimpleNamespace(stdout=b'')) as call:
            guest.ssh('/fixture/trust', '/fixture/selected', 'latchlane-admin', 'true')
            argv = call.call_args.args[0]
        for option in ('ControlMaster=no', 'ControlPath=none', 'ControlPersist=no', 'IdentityAgent=none', 'IdentitiesOnly=yes', 'PreferredAuthentications=publickey', 'StrictHostKeyChecking=yes'):
            self.assertIn(option, argv)
        self.assertEqual(argv[1:3], ['-F', '/dev/null'])
        options = argv[1:-2]
        result = subprocess.run(['ssh', '-G', *options, 'fixture.invalid'], capture_output=True, timeout=3, check=True)
        settings = result.stdout.decode().splitlines()
        for setting in ('controlmaster false', 'preferredauthentications publickey', 'identityagent none', 'identitiesonly yes', 'stricthostkeychecking true'):
            self.assertIn(setting, settings)

    def test_independent_conflict_requires_ipv4_evidence(self):
        host = host_fixture()
        with self.assertRaises(AssertionError): guest.require_classic_ipv4_drop(host)
        for family, accepted in (('ip6', False), ('ip', True)):
            host['nft']['stdout'] = json.dumps({'nftables': [{'chain': {'family': family, 'hook': 'forward', 'policy': 'drop'}}]})
            if accepted: guest.require_classic_ipv4_drop(host)
            else:
                with self.assertRaises(AssertionError): guest.require_classic_ipv4_drop(host)
        host['nft']['stdout'] = '{"nftables":[]}'
        for family, accepted in (('tables6', False), ('tables', True)):
            host['legacy'] = {family: {'ok': True, 'stdout': '*filter\n:FORWARD DROP [0:0]\nCOMMIT\n'}}
            if accepted: guest.require_classic_ipv4_drop(host)
            else:
                with self.assertRaises(AssertionError): guest.require_classic_ipv4_drop(host)
        # Ordering and opt-in guards remain explicit; no privileged path executes here.
        source = (HOST / 'tests/test_host_integration.py').read_text()
        conflict = source[source.index('    def test_00_classic_conflict_before_install'):source.index('    def test_native_lifecycle')]
        self.assertLess(conflict.index('ip_forward'), conflict.index('"start", "docker.service"'))
        self.assertLess(conflict.index('require_classic_ipv4_drop(before)'), conflict.index('self.installer.install'))
        self.assertIn('@unittest.skipUnless(ENABLED', source)

    def test_each_explicit_matrix_entry_runs_its_required_case(self):
        for backend in ('iptables', 'nftables'):
            for method in ('test_00_classic_conflict_before_install', 'test_native_lifecycle'):
                runs = (backend == 'iptables') == (method == 'test_00_classic_conflict_before_install')
                with patch.dict(os.environ, {'LATCHLANE_DOCKER_BACKEND': backend}):
                    if runs:
                        guest.require_backend_case(backend, method)
                    else:
                        with self.assertRaises(unittest.SkipTest): guest.require_backend_case(backend, method)


class GuestScenarioOrder(unittest.TestCase):
    def test_native_selection_runs_all_named_phases_in_order_without_guest_setup(self):
        import ast
        source = ast.parse((HOST / 'tests/test_host_integration.py').read_bytes())
        suite = next(node for node in source.body if isinstance(node, ast.ClassDef))
        scenario = next(node for node in suite.body if isinstance(node, ast.FunctionDef) and node.name == 'test_native_lifecycle')
        expected = ['phase_01_first_install_and_idempotency', 'phase_02_config_lifecycle_and_revocation',
                    'phase_03_effective_sudo_denials', 'phase_04_policy_reload_failure_stops_tunnel',
                    'phase_05_hardening_second_sessions_and_owner_repair', 'phase_06_actual_docker_backend_and_foreign_policy']
        phases = {node.name for node in suite.body if isinstance(node, ast.FunctionDef) and node.name.startswith('phase_')}
        self.assertEqual(phases, set(expected))
        scope, observed = {}, []
        exec(compile(ast.Module(body=[scenario], type_ignores=[]), '<offline scenario>', 'exec'), scope)
        selected = SimpleNamespace(**{name: lambda name=name: observed.append(name) for name in phases})
        scope['test_native_lifecycle'](selected)
        self.assertEqual(observed, expected)
