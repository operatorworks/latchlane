"""Offline behavior controls; privileged guest gates remain separate."""

import copy
import builtins
import hashlib
import io
import ipaddress
import json
import os
import stat
import subprocess
import tempfile
import unittest
import urllib.error
import urllib.request
import urllib.response
from contextlib import ExitStack, nullcontext
from email.message import Message
from pathlib import Path
from support import (
    wg_definition_fixture,
    HOST,
    POLICY,
    admin,
    fixture,
    host_fixture,
    inert_ufw_fixture,
    installer,
    load,
    match,
    owned_policy,
    policy,
    preflight,
    probe,
    request_fixture,
    root_metadata,
    rule,
)
from types import SimpleNamespace
from unittest.mock import patch


class ProbePublication(unittest.TestCase):

    def test_runtime_masks_require_persistent_inert_proof(self):
        for unit in ('global_nft', 'firewalld', 'ufw'):
            for state, allowed in (('masked-runtime', False), ('enabled', False), ('enabled-runtime', False),
                                   ('disabled', True), ('masked', True), ('unknown', False)):
                host = host_fixture()
                host[unit] = {'ok': True, 'stdout': 'LoadState=loaded\nActiveState=inactive\nUnitFileState=' + state}
                self.assertEqual(probe.assess(host, POLICY['overlay_cidr'], '12345')['global_loader'], allowed)
        host = inert_ufw_fixture()
        host['ufw']['stdout'] = 'LoadState=masked\nActiveState=inactive\nUnitFileState=masked-runtime'
        self.assertTrue(probe.assess(host, POLICY['overlay_cidr'], '12345')['global_loader'])
        host['ufw_recipe']['config'] = 'ENABLED=yes\n'
        self.assertFalse(probe.assess(host, POLICY['overlay_cidr'], '12345')['global_loader'])

    def test_wg_definition_requires_reviewed_disk_and_current_loaded_guards(self):
        host = host_fixture()
        self.assertTrue(probe.wg_definition_safe(host['wg_definition']))
        self.assertFalse(probe.wg_definition_safe(host['wg_definition'], owned=True))
        owned_policy(host)
        host.update(hub_policy={'data': POLICY}, table_owner={'data': POLICY})
        host['wg_definition'] = wg_definition_fixture(owned=True)
        self.assertTrue(probe.assess(host, POLICY['overlay_cidr'], '12345')['wg0_owner'])
        fields = dict(line.split('=', 1) for line in host['wg_definition']['stdout'].splitlines())
        for key, value in (('ExecStart', fields['ExecStart'].replace('--activate', '--unknown')),
                ('ExecStop', ''), ('ExecStopPost', ''), ('Requires', ''), ('BindsTo', ''),
                ('After', ''), ('NeedDaemonReload', 'yes'),
                ('ExecStart', wg_definition_fixture()['stdout'].split('ExecStart=', 1)[1].split('\n', 1)[0])):
            bad = copy.deepcopy(host)
            changed = {**fields, key: value}
            bad['wg_definition']['stdout'] = ''.join(k + '=' + v + '\n' for k, v in changed.items())
            self.assertFalse(probe.assess(bad, POLICY['overlay_cidr'], '12345')['wg0_owner'], key)
            with patch.object(installer, 'command') as command:
                with self.assertRaisesRegex(installer.Blocked, 'effective_wg_definition_mismatch'):
                    installer.activate_policy(bad, {}, False, False, SimpleNamespace(snapshot=lambda: bad, wg_definition_safe=probe.wg_definition_safe))
                self.assertFalse(any('daemon-reload' in c.args[0] for c in command.call_args_list))
        for digest in (None, '0' * 64):
            bad = copy.deepcopy(host)
            bad['wg_definition']['dropin_sha256'] = digest
            self.assertFalse(probe.assess(bad, POLICY['overlay_cidr'], '12345')['wg0_owner'])

    def test_legacy_facility_absence_is_distinct_from_failed_inventory(self):
        for case in ('empty', 'absent', 'permission', 'loaded-missing', 'truncated', 'short-truncated', 'invalid'):
            def opened(path, mode):
                self.assertIn(path, ('/proc/net/ip_tables_names', '/proc/net/ip6_tables_names'))
                if case in ('absent', 'loaded-missing'): raise FileNotFoundError()
                if case == 'permission': raise PermissionError()
                return io.BytesIO(b'x' * 65537 if case == 'truncated' else b'filter' if case == 'short-truncated' else b'\xff\n' if case == 'invalid' else b'')
            def metadata(path):
                self.assertIn(path, ('/sys/module/ip_tables', '/sys/module/ip6_tables'))
                if case == 'absent': raise FileNotFoundError()
                return SimpleNamespace()
            with patch.object(builtins, 'open', side_effect=opened), patch.object(probe.os, 'stat', side_effect=metadata), patch.object(probe, 'command', side_effect=AssertionError('unexpected host command')):
                facts = probe.legacy_table_facts()
            host = host_fixture()
            for boundary in ('before', 'after'): host[boundary].update(copy.deepcopy(facts))
            self.assertEqual(probe.legacy_inventory(host), case in ('empty', 'absent'))
            if case == 'absent':
                for module in ('ip_tables', 'ip6_tables'):
                    bad = copy.deepcopy(host)
                    bad['before']['modules'] += module + ' 1 0\n'
                    bad['after']['modules'] += module + ' 1 0\n'
                    self.assertFalse(probe.legacy_inventory(bad))
        for family in ('tables', 'tables6'):
            host = host_fixture()
            host['before'][family] = host['after'][family] = 'filter\n'
            host['legacy'][family] = {'ok': True, 'stdout': '*filter\n:FORWARD ACCEPT [0:0]\nCOMMIT\n'}
            self.assertTrue(probe.legacy_inventory(host))
            host['after'][family] = ''
            self.assertFalse(probe.legacy_inventory(host))
            host['after'][family] = 'filter\n'
            host['legacy'][family]['stdout'] = '*filter\n:FORWARD ACCEPT [0:0]\n'
            self.assertFalse(probe.legacy_inventory(host))

    def test_runtime_masked_ufw_still_collects_recipe_with_all_boundaries_stubbed(self):
        empty = {'ok': False, 'stdout': ''}
        off = {'ok': True, 'stdout': 'LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\n'}
        def service(unit):
            return {'ok': True, 'stdout': off['stdout'].replace('disabled', 'masked-runtime')} if unit == 'ufw.service' else off
        with ExitStack() as stack:
            for name, value in (('contents', ''), ('command', empty), ('identity', '12345'),
                    ('legacy_table_facts', {'tables': '', 'tables6': '', 'legacy_status': {'tables': 'read', 'tables6': 'read'}}),
                    ('protected_fact', None), ('protected_bytes_hash', None), ('admin_key_access', False),
                    ('forwarding_sources', {}), ('module_ready', False), ('listener_inventory', empty),
                    ('pending_wg_disk', {'safe': False, 'dropin_sha256': None}), ('policy_recipe', {})):
                stack.enter_context(patch.object(probe, name, return_value=value))
            stack.enter_context(patch.object(probe, 'service', side_effect=service))
            recipe = stack.enter_context(patch.object(probe, 'ufw_recipe', return_value={'fixture': True}))
            stack.enter_context(patch.object(probe.shutil, 'which', return_value=None))
            stack.enter_context(patch.object(probe.pwd, 'getpwnam', side_effect=KeyError))
            stack.enter_context(patch.object(Path, 'exists', return_value=False))
            stack.enter_context(patch.object(Path, 'glob', return_value=[]))
            stack.enter_context(patch.object(probe.os.path, 'lexists', return_value=False))
            facts = probe.snapshot()
        recipe.assert_called_once_with()
        self.assertEqual(facts['ufw_recipe'], {'fixture': True})

    def test_pending_disk_requires_exact_bytes_and_safe_metadata(self):
        expected = (HOST / 'wg0-policy.conf').read_bytes()
        expected_hash = hashlib.sha256(expected).hexdigest()
        self.assertEqual(hashlib.sha256(expected).hexdigest(), probe.reviewed_asset_hash(probe.WG_DROPIN))
        real_lstat, real_lexists = Path.lstat, os.path.lexists
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            dropdir, drop = root / 'dropins', root / 'dropins/10-latchlane.conf'
            def safe_stat(path):
                info = real_lstat(path)
                return root_metadata(info, info.st_mode if path.is_relative_to(root) else info.st_mode & ~0o022)
            def lexists(path):
                return False if str(path) == '/etc/wireguard/wg0.conf' or str(path).startswith(('/etc/systemd/', '/run/systemd/', '/usr/lib/systemd/', '/lib/systemd/', '/usr/local/lib/systemd/')) else real_lexists(path)
            real_fstat = os.fstat
            with patch.object(probe.os, 'fstat', side_effect=lambda fd: root_metadata(real_fstat(fd))), patch.object(probe, 'WG_DROPIN', str(drop)), patch.object(probe, 'reviewed_asset_hash', return_value=expected_hash), patch.object(Path, 'lstat', safe_stat), patch.object(probe.os.path, 'lexists', side_effect=lexists):
                self.assertTrue(probe.pending_wg_safe(probe.pending_wg_disk()))
                with patch.object(probe.os.path, 'lexists', side_effect=lambda path: str(path) == '/run/systemd/system/wg-quick@wg0.service.d' or lexists(path)):
                    self.assertFalse(probe.pending_wg_safe(probe.pending_wg_disk()))
                dropdir.mkdir(mode=0o755)
                self.assertTrue(probe.pending_wg_safe(probe.pending_wg_disk()))
                dropdir.chmod(0o777)
                self.assertFalse(probe.pending_wg_safe(probe.pending_wg_disk()))
                dropdir.chmod(0o755)
                drop.write_bytes(expected)
                drop.chmod(0o644)
                self.assertTrue(probe.pending_wg_safe(probe.pending_wg_disk()))
                drop.write_bytes(b'foreign')
                self.assertFalse(probe.pending_wg_safe(probe.pending_wg_disk()))
                drop.write_bytes(expected)
                (dropdir / 'foreign.conf').write_text('foreign')
                self.assertFalse(probe.pending_wg_safe(probe.pending_wg_disk()))
                (dropdir / 'foreign.conf').unlink()
                drop.unlink()
                drop.symlink_to(root / 'missing')
                self.assertFalse(probe.pending_wg_safe(probe.pending_wg_disk()))
            real_fstat = os.fstat
            with patch.object(probe.os, 'fstat', side_effect=lambda fd: root_metadata(real_fstat(fd))), patch.object(probe, 'WG_DROPIN', str(drop)), patch.object(probe, 'reviewed_asset_hash', return_value=expected_hash), patch.object(probe.os.path, 'lexists', side_effect=lexists):
                self.assertFalse(probe.pending_wg_safe(probe.pending_wg_disk()))

    def test_forwarding_aliases_globs_and_order(self):
        for key in ('net.ipv4.ip_forward', 'net/ipv4/conf/all/forwarding', 'net.ipv4.conf.all.forwarding',
                    'net.ipv4.conf.*.forwarding', 'net.ipv4.conf.wg*.forwarding', 'net.ipv4.*'):
            self.assertFalse(probe.forwarding_safe({'/etc/sysctl.d/99-fixture.conf': key + '=0\n'}), key)
            self.assertFalse(probe.forwarding_safe({'/etc/sysctl.d/20-fixture.conf': key + '=unknown\n'}), key)
        self.assertTrue(probe.forwarding_safe({'/etc/sysctl.d/20-fixture.conf': 'net.ipv4.conf.all.forwarding=0\n'}))
        for key in ('wg0', 'default', '*'):
            self.assertFalse(probe.forwarding_safe({'/etc/sysctl.d/20-fixture.conf': 'net.ipv4.conf.' + key + '.forwarding=0\n'}))
        self.assertTrue(probe.forwarding_safe({'/etc/sysctl.d/99-fixture.conf': 'net.ipv4.conf.eth0.forwarding=0\n'}))

    def test_foreign_reply_drop_translation_and_map_controls(self):
        destinations = [ipaddress.ip_network('10.77.0.0/24'), ipaddress.ip_network('198.51.100.1/32')]
        for hook in ('output', 'postrouting', 'input'):
            items = [{'chain': {'family': 'ip', 'table': 'fixture', 'name': 'base', 'hook': hook}},
                     {'rule': {'family': 'ip', 'table': 'fixture', 'chain': 'base', 'expr': [
                         {'match': {'op': '==', 'left': {'payload': {'protocol': 'ip', 'field': 'daddr'}}, 'right': '192.0.2.0/24'}}, {'drop': None}]}}]
            self.assertEqual(probe.foreign_safe(items, False, destinations), hook == 'input')
        items[0]['chain']['hook'] = 'prerouting'
        expr = items[1]['rule']['expr'] = [{'dnat': {'addr': '192.0.2.2', 'port': 1234}}]
        self.assertFalse(probe.foreign_safe(items, False, destinations))
        expr.insert(0, {'match': {'op': '==', 'left': {'meta': {'key': 'l4proto'}}, 'right': 'tcp'}})
        expr.insert(0, {'match': {'op': '==', 'left': {'fib': {'result': 'type', 'flags': ['daddr']}}, 'right': 'local'}})
        self.assertTrue(probe.foreign_safe(items, False, destinations))
        items = [{'chain': {'family': 'inet', 'table': 'fixture', 'name': 'base', 'hook': 'forward'}},
                 {'map': {'family': 'inet', 'table': 'fixture', 'name': 'interfaces', 'type': 'ifname', 'map': 'verdict', 'elem': [['eth0', {'drop': None}]]}},
                 {'rule': {'family': 'inet', 'table': 'fixture', 'chain': 'base', 'expr': [{'vmap': {'key': {'meta': {'key': 'iifname'}}, 'data': '@interfaces'}}]}}]
        self.assertTrue(probe.foreign_safe(items, False))
        for key, flags in (('wg*', []), ('eth0', ['interval']), ('', []), ('wg0', [])):
            items[1]['map'].update(elem=[[key, {'drop': None}]], flags=flags)
            self.assertFalse(probe.foreign_safe(items, False))

    def test_udp_occupancy_attributed_to_live_kind_and_port(self):
        host = host_fixture()
        policy = {'overlay_cidr': '10.77.0.0/24', 'interface': 'wg0', 'port': 51820}
        host.update(hub_policy={'data': policy}, table_owner={'data': policy})
        host['wg_definition'] = wg_definition_fixture(owned=True)
        host['listeners']['stdout'] = 'udp fixture port=51820 state=07'
        self.assertFalse(probe.assess(host, policy['overlay_cidr'], '12345')['udp_available'])
        host['addresses']['stdout'] = '[{"ifname":"wg0"}]'
        host['links'] = {'ok': True, 'stdout': '[{"ifname":"wg0","ifindex":41,"linkinfo":{"info_kind":"wireguard"}}]'}
        host.update(boot_id='fixture-boot', activation_owner={'data': {'interface': 'wg0', 'ifindex': 41, 'kind': 'wireguard', 'port': 51820, 'boot_id': 'fixture-boot'}})
        for port, ok, allowed in (('51820\n', True, True), ('1234\n', True, False), ('', False, False)):
            host['wg_listen'] = {'ok': ok, 'stdout': port}
            self.assertEqual(probe.assess(host, policy['overlay_cidr'], '12345')['udp_available'], allowed)
        host['listeners']['stdout'] = ''
        self.assertTrue(probe.assess(host, policy['overlay_cidr'], '12345')['udp_available'])

    def test_private_group_consistent(self):
        host = host_fixture()
        for group in ('latchlane-admin', 'latchlane-admin incus-admin', 'unexpected', ''):
            host['admin'] = {'present': True, 'uid': 1001, 'password_locked': True, 'groups': {'ok': True, 'stdout': group}, 'sudo': {'ok': True, 'stdout': '(root) NOPASSWD: NOSETENV: /usr/local/sbin/latchlane-admin status'}}
            allowed = group == 'latchlane-admin'
            self.assertEqual(probe.assess(host, '10.77.0.0/24', '12345')['admin_groups'], allowed)
            if allowed:
                installer.existing_admin(host, {'action': 'install'})
            else:
                with self.assertRaises(installer.Blocked): installer.existing_admin(host, {'action': 'install'})
            complete = '\n'.join('(root) NOPASSWD: ' + line.split('NOPASSWD:', 1)[1].strip() for line in (HOST / 'sudoers-latchlane-admin').read_text().splitlines() if line.startswith('latchlane-admin '))
            with patch.object(installer, 'command', side_effect=[SimpleNamespace(stdout=group.encode()), SimpleNamespace(stdout=complete.encode())]), patch.object(installer.pwd, 'getpwnam', return_value=SimpleNamespace(pw_uid=1001)):
                if allowed: installer.verify_admin_privileges()
                else:
                    with self.assertRaises(installer.Blocked): installer.verify_admin_privileges()


    def test_ipv4_routes_capture_and_bridge_proof_ignores_ipv6(self):
        host = host_fixture()
        host['links'] = {'ok': True, 'stdout': '[{"ifname":"fixture-bridge","linkinfo":{"info_kind":"bridge"}}]'}
        host['routes']['stdout'] = json.dumps([{'dev': 'fixture-bridge', 'dst': '192.0.2.0/24'}, {'dev': 'fixture-bridge', 'dst': str(ipaddress.IPv6Network((255 << 120, 8)))}])
        with patch.object(probe, 'foreign_safe', return_value=True) as safe:
            self.assertTrue(probe.assess(host, '10.77.0.0/24', '12345')['foreign_policy'])
            self.assertEqual(safe.call_args.args[3], {'fixture-bridge'})
        calls = []
        with patch.object(probe, 'legacy_table_facts', return_value={'tables': '', 'tables6': '', 'legacy_status': {'tables': 'read', 'tables6': 'read'}}), patch.object(probe, 'ufw_recipe', return_value={}), patch.object(probe, 'protected_bytes_hash', return_value=None), patch.object(probe, 'policy_recipe', return_value={}), patch.object(probe, 'forwarding_sources', return_value={}), patch.object(probe, 'listener_inventory', return_value={'ok': True, 'stdout': ''}), patch.object(probe, 'module_ready', return_value=False), patch.object(probe, 'command', side_effect=lambda argv: calls.append(argv) or {'ok': False, 'stdout': ''}), patch.object(probe, 'contents', return_value=''), patch.object(probe, 'protected_fact', return_value=None), patch.object(probe, 'pending_wg_disk', return_value=False), patch.object(probe, 'admin_key_access', return_value=False), patch.object(probe, 'identity', return_value='12345'), patch.object(probe.pwd, 'getpwnam', side_effect=KeyError):
            probe.snapshot()
        self.assertIn(['/usr/sbin/ip', '-4', '-j', 'route', 'show', 'table', 'all'], calls)
        self.assertIn(['/usr/sbin/ip', '-4', '-j', 'rule', 'show'], calls)
        self.assertIn(['/usr/sbin/ip', '-j', '-6', 'route', 'show', 'table', 'all'], calls)


class ProbeTests(unittest.TestCase):
    def test_sole_sudo_denial_resume_is_target_bound(self):
        host = host_fixture()
        host.update(machine_hash='fixture', install_journal={'data': {'account_pending': True,
                    'target_sha256': hashlib.sha256(b'12345:fixture').hexdigest()}})
        host['admin'] = {'present': True, 'uid': 1001, 'password_locked': True,
                         'groups': {'ok': True, 'stdout': 'latchlane-admin'}}
        denial = b'User latchlane-admin is not allowed to run sudo on remote.fixture.invalid.\n'
        short_denial = denial.replace(b'remote.fixture.invalid', b'remote')
        argv = ['/usr/bin/sudo', '-n', '-l', '-U', 'latchlane-admin']
        for stdout, stderr, code, allowed in ((denial, b'', 0, True), (b'', denial, 1, True),
                (denial, b'', 1, True), (b'', denial, 0, True),
                (short_denial, b'', 0, True), (b'', short_denial, 1, True),
                (denial, b'error', 0, False), (denial, denial, 1, False),
                (denial.replace(b'remote.fixture.invalid', b'foreign.fixture.invalid'), b'', 0, False),
                (b'', denial.replace(b'remote.fixture.invalid', b'foreign.fixture.invalid'), 1, False),
                (denial + b'extra\n', b'', 0, False), (denial, b'', 2, False)):
            with patch.object(probe.platform, 'node', return_value='remote.fixture.invalid'), patch.object(probe.subprocess, 'run', return_value=subprocess.CompletedProcess(argv, code, stdout, stderr)):
                host['admin']['sudo'] = probe.command(argv)
                self.assertIs(host['admin']['sudo']['no_grants'], allowed)
                if allowed:
                    self.assertEqual(host['admin']['sudo']['stdout'], '')
            with patch.object(probe.platform, 'node', side_effect=AssertionError('consumer read local identity')):
                self.assertEqual(preflight.load_probe().assess(host, POLICY['overlay_cidr'], '12345')['admin_sudo'], allowed)
                if allowed:
                    installer.existing_admin(host, {'action': 'install', 'droplet_id': '12345'})
                    with self.assertRaises(installer.Blocked): installer.existing_admin(host, {'action': 'harden', 'droplet_id': '12345'})
                    bad = copy.deepcopy(host)
                    bad['install_journal']['data']['target_sha256'] = '0' * 64
                    self.assertFalse(probe.assess(bad, POLICY['overlay_cidr'], '12345')['admin_sudo'])
                    with self.assertRaises(installer.Blocked): installer.existing_admin(bad, {'action': 'install', 'droplet_id': '12345'})
                else:
                    with self.assertRaises(installer.Blocked): installer.existing_admin(host, {'action': 'install', 'droplet_id': '12345'})

    def test_dormant_foreign_and_password_refusal(self):
        for fact in ("profile", "override"):
            host = host_fixture()
            host["wg_metadata"][fact] = True
            self.assertFalse(probe.assess(host, POLICY["overlay_cidr"], "12345")["wg0_owner"])
        host = host_fixture()
        host["wg_unit"]["stdout"] = "LoadState=loaded\nActiveState=inactive\nUnitFileState=enabled"
        self.assertFalse(probe.assess(host, POLICY["overlay_cidr"], "12345")["wg0_owner"])
        for locked in (False, None, True):
            host = host_fixture()
            host["admin"] = {"present": True, "uid": 1001, "password_locked": locked, "groups": {"ok": True, "stdout": "latchlane-admin"}, "sudo": {"ok": True, "stdout": "(root) NOPASSWD: NOSETENV: /usr/local/sbin/latchlane-admin status"}}
            self.assertEqual(probe.assess(host, POLICY["overlay_cidr"], "12345")["admin_groups"], locked is True)

    def test_forwarding_and_short_hostname(self):
        self.assertTrue(probe.forwarding_safe({}))
        self.assertTrue(probe.forwarding_safe({"/etc/sysctl.d/20-fixture.conf": "net.ipv4.ip_forward=0\n"}))
        self.assertFalse(probe.forwarding_safe({"/etc/sysctl.d/99-fixture.conf": "net.ipv4.ip_forward=0\n"}))
        for name, allowed in (("fixture.example.invalid", True), ("fixture", True), ("other", False)):
            result = subprocess.CompletedProcess([], 1, b"", ("User latchlane-admin is not allowed to run sudo on " + name + ".\n").encode())
            with patch.object(probe.platform, "node", return_value="fixture.example.invalid"), patch.object(probe.subprocess, "run", return_value=result):
                self.assertEqual(probe.command(["/usr/bin/sudo", "-n", "-l", "-U", "latchlane-admin"])["no_grants"], allowed)

    def test_interface_map_reachability_independent_fixture(self):
        # Native bridge verdict map: required wg0 relay cannot hit docker0.
        items = [
            {"chain": {"family": "ip", "table": "fixture", "name": "relay", "hook": "forward", "policy": "accept"}},
            {"chain": {"family": "ip", "table": "fixture", "name": "isolation"}},
            {"map": {"family": "ip", "table": "fixture", "name": "ports", "type": "ifname", "map": "verdict", "elem": [["docker0", {"jump": {"target": "isolation"}}]]}},
            {"rule": {"family": "ip", "table": "fixture", "chain": "relay", "expr": [{"vmap": {"key": {"meta": {"key": "oifname"}}, "data": "@ports"}}]}},
            {"rule": {"family": "ip", "table": "fixture", "chain": "isolation", "expr": [{"drop": None}]}},
        ]
        self.assertTrue(probe.foreign_safe(items, False))
        for key in ("wg0",):
            changed = copy.deepcopy(items)
            changed[2]["map"]["elem"][0][0] = key
            self.assertFalse(probe.foreign_safe(changed, False))
        changed = copy.deepcopy(items)
        changed[2]["map"].pop("elem")
        self.assertFalse(probe.foreign_safe(changed, False))
        changed = copy.deepcopy(items)
        changed[0]["chain"]["policy"] = "drop"
        self.assertFalse(probe.foreign_safe(changed, False))

    def test_runtime_forwarding_one_still_publishes_persistence(self):
        writes = []
        with patch.object(installer, "module", return_value=probe), patch.object(probe, "forwarding_facts", return_value=host_fixture()), patch.object(installer, "command") as command:
            installer.ensure_forwarding({"ip_forward": "1\n"}, lambda *args: writes.append(args))
            command.assert_not_called()
        self.assertEqual(writes, [("/etc/sysctl.d/90-latchlane.conf", b"net.ipv4.ip_forward = 1\n", 0o644)])

    def test_realistic_effective_sudo_tag_order_and_inherited_setenv(self):
        prefix = ('Matching Defaults entries for latchlane-admin on fixture:\n'
                  '    env_reset, setenv\n'
                  'User latchlane-admin may run the following commands on fixture:\n')
        def listing(tags):
            return prefix + '\n'.join('(root) ' + tags + '/usr/local/sbin/latchlane-admin ' + verb
                                      for verb in sorted(probe.ADMIN_VERBS))
        for tags in ('NOPASSWD: NOSETENV: ', 'NOSETENV: NOPASSWD: ',
                     'SETENV: NOSETENV: NOPASSWD: '):
            self.assertEqual(probe.sudo_grants(listing(tags), complete=True), probe.ADMIN_VERBS)
        for tags in ('NOPASSWD: ', 'NOSETENV: NOPASSWD: SETENV: ',
                     'NOSETENV: NOPASSWD: PASSWD: ', 'NOSETENV: '):
            self.assertIsNone(probe.sudo_grants(listing(tags), complete=True))
        asset = (HOST / 'sudoers-latchlane-admin').read_text().splitlines()[1:]
        effective = prefix + '\n'.join('(root) ' + line.split('ALL=(root) ', 1)[1] for line in asset)
        self.assertEqual(len(asset), 10)
        self.assertEqual(probe.sudo_grants(effective, complete=True), probe.ADMIN_VERBS)

    def test_legacy_tcp_flags_exact_arity_and_conservative_paths(self):
        destinations = [ipaddress.ip_network(POLICY['overlay_cidr']), ipaddress.ip_network('192.0.2.1/32')]
        def safe(rule):
            return probe.legacy_safe('*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n' + rule + '\nCOMMIT\n', destinations)
        self.assertTrue(safe('-A INPUT -p tcp -j DROP'))
        self.assertTrue(safe('-A INPUT -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -j DROP'))
        for rule in ('-A FORWARD -p tcp --tcp-flags SYN SYN -j DROP',
                     '-A INPUT ! -p tcp --tcp-flags SYN SYN -j DROP',
                     '-A INPUT -p tcp --tcp-flags SYN', '-A INPUT -p tcp --tcp-flags',
                     '-A INPUT -p tcp --tcp-flags UNKNOWN SYN -j DROP',
                     '-A INPUT -p tcp --unknown value -j DROP',
                     '-A INPUT -p tcp --tcp-flags SYN SYN !',
                     '-A INPUT -p tcp ! ! --tcp-flags SYN SYN -j DROP'):
            self.assertFalse(safe(rule))

    def test_already_active_start_and_status_require_live_forwarding(self):
        desired = admin.parse(fixture(0), POLICY)
        record = json.dumps({'rollout': 'applied', 'intended_sha256': admin.revision(desired)}).encode()
        for failure in (None, admin.Rejected('live_forwarding_not_ready'), admin.Rejected('live_forwarding_unknown')):
            with self.subTest(healthy=failure is None), ExitStack() as stack:
                stack.enter_context(patch.object(admin, 'read', side_effect=lambda path: record if path == admin.ROLLOUT else fixture(0)))
                stack.enter_context(patch.object(admin.os.path, 'exists', return_value=True))
                for name in ('require_live_owner', 'confirmed_revision'):
                    stack.enter_context(patch.object(admin, name))
                for name in ('present', 'table_present'):
                    stack.enter_context(patch.object(admin, name, return_value=True))
                stack.enter_context(patch.object(admin, 'live_peers', return_value=desired[1]))
                stack.enter_context(patch.object(admin, 'rollout_lock', side_effect=nullcontext))
                run = stack.enter_context(patch.object(admin, 'run', return_value=SimpleNamespace(stdout=b'active\n')))
                save = stack.enter_context(patch.object(admin, 'save_rollout'))
                pending = stack.enter_context(patch.object(admin, 'failure_rollout'))
                forwarding = stack.enter_context(patch.object(admin, 'forwarding_ready', side_effect=failure))
                if failure:
                    with self.assertRaises(admin.Rejected): admin.execute('start', POLICY)
                    save.assert_not_called()
                    pending.assert_called_once()
                    self.assertEqual(str(pending.call_args.args[0]), 'rollout_pending')
                else:
                    self.assertEqual(admin.execute('start', POLICY)['rollout'], 'applied')
                self.assertEqual(admin.status(POLICY)['rollout'], 'rollout_pending' if failure else 'applied')
                self.assertEqual(forwarding.call_count, 2)
                self.assertFalse(any('sysctl' in item for call in run.call_args_list for item in call.args[0]))

    def test_snapshot_never_queries_unloaded_nft_or_socket_diag(self):
        calls = []
        def command(argv):
            calls.append(argv)
            return {"ok": True, "stdout": ""}
        with patch.object(probe, 'legacy_table_facts', return_value={'tables': '', 'tables6': '', 'legacy_status': {'tables': 'read', 'tables6': 'read'}}), patch.object(probe, 'ufw_recipe', return_value={}), patch.object(probe, 'protected_bytes_hash', return_value=None), patch.object(probe, 'pending_wg_disk', return_value=False), patch.object(probe, 'policy_recipe', return_value={}), patch.object(probe, 'forwarding_sources', return_value={}), patch.object(probe, 'listener_inventory', return_value={'ok': True, 'stdout': ''}), patch.object(probe, 'module_ready', return_value=False), patch.object(probe, "command", side_effect=command), patch.object(probe, "contents", return_value=""), patch.object(probe, "protected_fact", return_value=None), patch.object(probe, "admin_key_access", return_value=False), patch.object(probe.Path, "is_dir", return_value=False), patch.object(probe, "identity", return_value="12345"), patch.object(probe.pwd, "getpwnam", side_effect=KeyError):
            host = probe.snapshot()
        self.assertFalse(host["nft"]["ok"])
        self.assertFalse(any(argv[0].endswith(("/nft", "/ss", "-save")) for argv in calls))

    def test_remote_policy_is_only_assessment_authority(self):
        host = host_fixture()
        host["addresses"]["stdout"] = '[{"ifname":"wg0"}]'
        host["hub_policy"] = host["table_owner"] = {"data": POLICY, "uid": 0, "mode": 0o600}
        host['wg_definition'] = wg_definition_fixture(owned=True)
        host["policy_unit"] = {"ok": True, "stdout": "LoadState=loaded\nActiveState=active\nUnitFileState=enabled"}
        host.update(boot_id="fixture-boot", activation_owner={"data": {"interface": "wg0", "ifindex": 41, "kind": "wireguard", "port": 51820, "boot_id": "fixture-boot"}}, links={"ok": True, "stdout": '[{"ifname":"wg0","ifindex":41,"linkinfo":{"info_kind":"wireguard"}}]'}, wg_listen={"ok": True, "stdout": "51820"})
        with patch.object(probe, "contents", side_effect=AssertionError("local read")):
            self.assertTrue(probe.assess(host, POLICY["overlay_cidr"], "12345")["wg0_owner"])

    def test_unowned_table_collision_blocks_even_accept_policy(self):
        host = host_fixture()
        host["nft"]["stdout"] = json.dumps({"nftables": [{"table": {"family": "inet", "name": "latchlane"}}]})
        self.assertFalse(probe.assess(host, POLICY["overlay_cidr"], "12345")["table_ownership"])
        host["hub_policy"] = host["table_owner"] = {"data": POLICY}
        host['wg_definition'] = wg_definition_fixture(owned=True)
        self.assertTrue(probe.assess(host, POLICY["overlay_cidr"], "12345")["table_ownership"])

    def test_service_unknown_failed_and_active_loaders_block(self):
        self.assertEqual(probe.service_state({"ok": False, "returncode": 1, "stdout": "LoadState=not-found\nActiveState=inactive\nUnitFileState="}), "absent")
        for name in ("ufw", "firewalld", "global_nft", "docker_service"):
            for result in ({"ok": False, "stdout": ""}, {"ok": True, "stdout": "LoadState=loaded\nActiveState=failed\nUnitFileState=disabled"}):
                host = host_fixture()
                host[name] = result
                checks = probe.assess(host, POLICY["overlay_cidr"], "12345")
                self.assertFalse(checks["docker_inventory" if name == "docker_service" else "global_loader"])
        host = host_fixture()
        host["global_nft"]["stdout"] = "LoadState=loaded\nActiveState=active\nUnitFileState=disabled"
        self.assertFalse(probe.assess(host, POLICY["overlay_cidr"], "12345")["global_loader"])

    def test_realistic_docker_null_ipam_and_backend_object(self):
        host = host_fixture()
        host["docker_service"] = {"ok": True, "stdout": "LoadState=loaded\nActiveState=active\nUnitFileState=enabled"}
        host.update({key: {"ok": True, "stdout": ""} for key in ("docker_info", "docker_networks", "docker_containers")})
        host["docker_info"]["stdout"] = '{"Driver":"iptables","Info":[["key","value"]]}'
        host["docker_subnets"] = [{"ok": True, "stdout": value} for value in ('[{"Subnet":"192.0.2.0/24"}]', 'null', 'null')]
        self.assertTrue(all(probe.assess(host, POLICY["overlay_cidr"], "12345").values()))
        for bad in ('{}', '[true]', '[{"Subnet":1}]', '"unknown"'):
            host["docker_subnets"][1]["stdout"] = bad
            self.assertFalse(probe.assess(host, POLICY["overlay_cidr"], "12345")["docker_inventory"])
        for raw in ('"iptables"', '{}', '{"Driver":"unknown"}'):
            with self.assertRaises(ValueError):
                probe.docker_backend(raw)

    def test_partial_account_needs_protected_target_bound_intent(self):
        host = host_fixture()
        host["machine_hash"] = "fixture"
        host["admin"] = {"present": True, "uid": 1001, "password_locked": True, "groups": {"ok": True, "stdout": "latchlane-admin"}, "sudo": {"ok": False, "stdout": "", "no_grants": True}}
        self.assertFalse(probe.assess(host, POLICY["overlay_cidr"], "12345")["admin_sudo"])
        import hashlib
        host["install_journal"] = {"data": {"account_pending": True, "target_sha256": hashlib.sha256(b"12345:fixture").hexdigest()}}
        self.assertTrue(probe.assess(host, POLICY["overlay_cidr"], "12345")["admin_sudo"])
        host["admin"]["sudo"]["stdout"] = "(ALL) NOPASSWD: ALL"
        self.assertFalse(probe.assess(host, POLICY["overlay_cidr"], "12345")["admin_sudo"])

    def test_first_install_and_foreign_drop(self):
        host = host_fixture()
        self.assertTrue(all(probe.assess(host, "10.77.0.0/24", "12345").values()))
        host["nft"]["stdout"] = json.dumps({"nftables": [{"chain": {"table": "foreign", "policy": "drop", "hook": "forward"}}]})
        self.assertFalse(probe.assess(host, "10.77.0.0/24", "12345")["foreign_policy"])
        host = host_fixture()
        host["after"]["modules"] += "unexpected 1 0\n"
        self.assertFalse(probe.assess(host, "10.77.0.0/24", "12345")["probe_read_only"])

    def test_read_only_probe_contract(self):
        text = (HOST / "host-probe.py").read_text()
        for forbidden in ("modprobe", '"iptables", "-L"', '"iptables-save"]', '"restart"', '"showconf"', '"dump"'):
            self.assertNotIn(forbidden, text)
        self.assertIn('before[family]', text)
        self.assertNotIn('"-t", table', text)
        self.assertIn('command([tool])', text)

    def test_normalized_structural_comparison(self):
        first = {"rule": {"counter": {"packets": 2, "bytes": 4}, "handle": 5, "expr": [{"drop": None}]}}
        second = copy.deepcopy(first)
        second["rule"]["handle"] = 10
        second["rule"]["counter"]["bytes"] = 200
        self.assertEqual(probe.normalized(first), probe.normalized(second))
        second["rule"]["expr"] = [{"accept": None}]
        self.assertNotEqual(probe.normalized(first), probe.normalized(second))

    def test_candidate_sudoers_validation_failure(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(installer, "command", side_effect=installer.Blocked("validation")):
            with self.assertRaises(installer.Blocked):
                installer.validate_sudoers(b"invalid fixture\n", directory)
            self.assertEqual(os.listdir(directory), [])

    def test_effective_unexpected_sudo_grant_rejected(self):
        class Result:
            def __init__(self, raw):
                self.stdout = raw
        with patch.object(installer.pwd, "getpwnam") as account, patch.object(installer, "command", side_effect=[Result(b"latchlane-admin\n"), Result(b"    (ALL) NOPASSWD: ALL\n")]):
            account.return_value.pw_uid = 1001
            with self.assertRaisesRegex(installer.Blocked, "unexpected_effective"):
                installer.verify_admin_privileges()

    def test_first_adoption_requires_disk_and_loaded_unit_is_rechecked(self):
        host = host_fixture()
        host['wg_pending_disk'] = False
        self.assertFalse(probe.assess(host, POLICY['overlay_cidr'], '12345')['wg0_owner'])
        host['wg_pending_disk'] = {'safe': True, 'dropin_sha256': None}
        self.assertTrue(probe.assess(host, POLICY['overlay_cidr'], '12345')['wg0_owner'])
        with patch.object(installer, 'command', return_value=SimpleNamespace(returncode=0)) as command:
            with self.assertRaisesRegex(installer.Blocked, 'definition'):
                installer.activate_policy(host, {}, True, False, SimpleNamespace(source_fingerprint=probe.source_fingerprint, policy_fingerprint=probe.policy_fingerprint, target_fingerprint=probe.target_fingerprint, wg_definition_safe=probe.wg_definition_safe, snapshot=lambda: host))
            self.assertIn('daemon-reload', command.call_args_list[0].args[0])

    def test_strict_sudo_body_and_complete_coverage(self):
        grants = '\n'.join('(root) NOPASSWD: NOSETENV: /usr/local/sbin/latchlane-admin ' + v for v in sorted(probe.ADMIN_VERBS))
        header = 'User latchlane-admin may run the following commands on fixture.example.invalid:\n'
        self.assertEqual(probe.sudo_grants(header + grants, complete=True), probe.ADMIN_VERBS)
        for output in (grants + '\n    /extra/argument', grants.replace(' status', ' * status'), 'unknown header\n' + grants, header + grants + ' extra'):
            self.assertIsNone(probe.sudo_grants(output))
        self.assertIsNone(probe.sudo_grants('(root) NOPASSWD: NOSETENV: /usr/local/sbin/latchlane-admin status', complete=True))
        self.assertEqual(probe.sudo_grants('(ALL) NOPASSWD: ALL', True), {'foundation'})
        self.assertIsNone(probe.sudo_grants('(ALL) NOPASSWD: ALL'))
        for output, allowed in ((header + grants, True), (header + grants + '\n    /extra/argument', False)):
            host = host_fixture()
            host['admin'] = {'present': True, 'uid': 1001, 'password_locked': True, 'groups': {'ok': True, 'stdout': 'latchlane-admin'}, 'sudo': {'ok': True, 'stdout': output}}
            self.assertEqual(probe.assess(host, POLICY['overlay_cidr'], '12345')['admin_sudo'], allowed)
            if allowed:
                installer.existing_admin(host, {'action': 'install'})
            else:
                with self.assertRaises(installer.Blocked): installer.existing_admin(host, {'action': 'install'})
            with patch.object(installer, 'command', side_effect=[SimpleNamespace(stdout=b'latchlane-admin'), SimpleNamespace(stdout=output.encode())]), patch.object(installer.pwd, 'getpwnam', return_value=SimpleNamespace(pw_uid=1001)):
                if allowed: installer.verify_admin_privileges()
                else:
                    with self.assertRaises(installer.Blocked): installer.verify_admin_privileges()

    def test_actual_urllib_redirect_never_requests_second_origin_and_complete_id(self):
        class Transport(urllib.request.HTTPHandler):
            def http_open(self, request):
                calls.append(request.full_url)
                headers = Message()
                if redirect:
                    headers['Location'] = 'http://metadata.example.invalid/other'
                if length is not None: headers['Content-Length'] = length
                response = urllib.response.addinfourl(io.BytesIO(body), headers, request.full_url, 302 if redirect else 200)
                response.msg = 'fixture'
                return response
        original = urllib.request.build_opener
        for redirect, body, length, accepted in ((True, b'', None, False), (False, b'12345', '5', True),
                (False, b'12345', '6', False), (False, b'12345678901', None, False),
                (False, b'12345' * 30, None, False), (False, b'012345', None, False),
                (False, b'0', None, False), (False, b'-1', None, False), (False, b'12345\n', None, False),
                (False, b'2147483648', None, False), (False, b'', None, False)):
            calls = []
            with patch.object(probe.urllib.request, 'build_opener', side_effect=lambda *handlers: original(*handlers, Transport())):
                if accepted: self.assertEqual(probe.identity(), '12345')
                else:
                    with self.assertRaises(ValueError): probe.identity()
            self.assertEqual(len(calls), 1)

    def test_actual_snapshot_unfiltered_observed_families_and_live_forwarding(self):
        calls, reads = [], []
        files = {'/proc/modules': 'fixture 1 0\n', '/proc/net/ip_tables_names': 'filter\nnat\n',
                 '/proc/net/ip6_tables_names': 'filter\n', '/proc/sys/net/ipv4/conf/default/forwarding': '1\n',
                 '/proc/sys/net/ipv4/conf/wg0/forwarding': None}
        def contents(path):
            reads.append(path)
            return files.get(path, '')
        with ExitStack() as stack:
            stack.enter_context(patch.object(probe, 'command', side_effect=lambda argv: calls.append(argv) or {'ok': False, 'stdout': ''}))
            stack.enter_context(patch.object(probe, 'contents', side_effect=contents))
            for name, value in (('ufw_recipe', {}), ('legacy_table_facts', {'tables': 'filter\nnat\n', 'tables6': 'filter\n', 'legacy_status': {'tables': 'read', 'tables6': 'read'}}), ('protected_bytes_hash', None), ('forwarding_sources', {}), ('listener_inventory', {'ok': True, 'stdout': ''}), ('module_ready', False), ('protected_fact', None), ('pending_wg_disk', False), ('policy_recipe', {}),
                                ('admin_key_access', False), ('identity', '12345')):
                stack.enter_context(patch.object(probe, name, return_value=value))
            stack.enter_context(patch.object(probe.pwd, 'getpwnam', side_effect=KeyError))
            host = probe.snapshot()
        self.assertEqual([argv for argv in calls if 'legacy-save' in argv[0]],
                         [['/usr/sbin/iptables-legacy-save'], ['/usr/sbin/ip6tables-legacy-save']])
        self.assertEqual(set(host['legacy']), {'tables', 'tables6'})
        self.assertEqual(host['forwarding_live'], {'default': '1\n', 'wg0': None})
        self.assertIn('/proc/sys/net/ipv4/conf/default/forwarding', reads)
        self.assertIn('/proc/sys/net/ipv4/conf/wg0/forwarding', reads)

    def test_inventory_disappeared_extra_duplicate_truncated_unknown(self):
        host = host_fixture()
        host['before']['tables'] = host['after']['tables'] = 'filter\nnat\n'
        good = '*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n*nat\n:POSTROUTING ACCEPT [0:0]\nCOMMIT\n'
        for raw, after, expected in ((good, 'filter\nnat\n', True),
                (good, 'filter\n', False), (good.replace('*nat', '*raw'), 'filter\nnat\n', False),
                (good + '*raw\nCOMMIT\n', 'filter\nnat\n', False),
                (good + '*filter\nCOMMIT\n', 'filter\nnat\n', False),
                (good.rsplit('COMMIT', 1)[0], 'filter\nnat\n', False),
                (good + '-A INPUT -j ACCEPT\n', 'filter\nnat\n', False)):
            host['after']['tables'] = after
            host['legacy'] = {'tables': {'ok': True, 'stdout': raw}}
            self.assertEqual(probe.assess(host, POLICY['overlay_cidr'], '12345')['foreign_policy'], expected)

    def test_ufw_omitted_empty_field_and_nonempty_override(self):
        host = inert_ufw_fixture()
        self.assertNotIn('EnvironmentFiles=', host['ufw_recipe']['definition']['stdout'])
        self.assertTrue(probe.ufw_inert(host))
        host['ufw_recipe']['definition']['stdout'] += 'EnvironmentFiles=/fixture/override\n'
        self.assertFalse(probe.ufw_inert(host))

    def test_bridge_gateway_actual_assess_native_legacy_and_unproven(self):
        # Construct a synthetic RFC1918 subnet without embedding a private deployment address.
        subnet, gateway = '172.' + str(16 + 3) + '.0.0/16', '172.' + str(16 + 3) + '.0.1'
        for hook, field, action, legacy in (
                ('postrouting', 'saddr', 'masquerade', '-A POSTROUTING -s ' + subnet + ' ! -o fixture-bridge -j MASQUERADE'),
                ('prerouting', 'daddr', 'drop', '-A PREROUTING -d ' + subnet + ' ! -i fixture-bridge -j DROP')):
            for native in (False, True):
                host = host_fixture()
                host['addresses']['stdout'] = json.dumps([{'ifname': 'eth0', 'addr_info': [{'family': 'inet', 'local': '192.0.2.1'}]},
                    {'ifname': 'fixture-bridge', 'addr_info': [{'family': 'inet', 'local': gateway}]}])
                host['links']['stdout'] = json.dumps([{'ifname': 'fixture-bridge', 'linkinfo': {'info_kind': 'bridge'}}])
                host['routes']['stdout'] = json.dumps([{'dev': 'eth0', 'dst': 'default'}, {'dev': 'fixture-bridge', 'dst': subnet}])
                if native:
                    expr = [match({'payload': {'protocol': 'ip', 'field': field}}, subnet),
                            match({'meta': {'key': 'oifname' if hook == 'postrouting' else 'iifname'}}, 'fixture-bridge', '!='), {action: None}]
                    host['nft']['stdout'] = json.dumps({'nftables': policy(hook, expr)})
                else:
                    host['before']['tables'] = host['after']['tables'] = 'nat\n'
                    host['legacy'] = {'tables': {'ok': True, 'stdout': '*nat\n:' + hook.upper() + ' ACCEPT [0:0]\n' + legacy + '\nCOMMIT\n'}}
                self.assertTrue(probe.assess(host, POLICY['overlay_cidr'], '12345')['foreign_policy'])
                for routes, links in (([{'dev': 'fixture-bridge', 'dst': 'default'}], True),
                        ([{'dev': 'fixture-bridge', 'dst': '8.' + str(8) + '.0.0/16'}], True), (None, False)):
                    bad = copy.deepcopy(host)
                    if routes: bad['routes']['stdout'] = json.dumps(routes)
                    if not links: bad['links']['stdout'] = '[]'
                    self.assertFalse(probe.assess(bad, POLICY['overlay_cidr'], '12345')['foreign_policy'])

    def test_live_forwarding_unknown_incompatible_and_approved_enable_recheck(self):
        host = host_fixture()
        self.assertTrue(probe.assess(host, POLICY['overlay_cidr'], '12345')['forwarding_live'])
        for live in (None, {}, {'default': '0\n', 'wg0': None}, {'default': 'bad', 'wg0': None},
                     {'default': '1\n', 'wg0': '0\n'}):
            bad = copy.deepcopy(host)
            bad['forwarding_live'] = live
            self.assertFalse(probe.assess(bad, POLICY['overlay_cidr'], '12345')['forwarding_live'])
        host['links']['stdout'] = '[{"ifname":"wg0"}]'
        for value, expected in (('0\n', False), (None, False), ('1\n', True)):
            host['forwarding_live']['wg0'] = value
            self.assertEqual(probe.assess(host, POLICY['overlay_cidr'], '12345')['forwarding_live'], expected)
        before, after = host_fixture(), host_fixture()
        before['ip_forward'] = before['forwarding_live']['default'] = '0\n'
        self.assertTrue(probe.assess(before, POLICY['overlay_cidr'], '12345')['forwarding_live'])
        for result, accepted in ((before, False), (after, True)):
            with patch.object(installer, 'module', return_value=probe), patch.object(probe, 'forwarding_facts', return_value=result), patch.object(installer, 'command') as command:
                if accepted: installer.ensure_forwarding(before, lambda *a: None)
                else:
                    with self.assertRaises(installer.Blocked): installer.ensure_forwarding(before, lambda *a: None)
                command.assert_called_once_with(['/usr/sbin/sysctl', '-p', '/etc/sysctl.d/90-latchlane.conf'])
        with patch.object(installer, 'module', return_value=probe), patch.object(probe, 'forwarding_facts', return_value=after), patch.object(installer, 'command') as command:
            installer.ensure_forwarding(after, lambda *a: None)
            command.assert_not_called()
        # Activation also checks actual proc values before calling wg-quick.
        for default, live, exists, accepted in (('1\n', '1\n', True, True), ('0\n', '1\n', False, False),
                                               ('1\n', '0\n', True, False), ('1\n', None, False, True)):
            def read(path):
                return default if '/default/' in str(path) else live if '/wg0/' in str(path) else '1\n'
            with patch.object(Path, 'read_text', read), patch.object(admin.os.path, 'exists', return_value=exists):
                if accepted: admin.forwarding_ready()
                else:
                    with self.assertRaises(admin.Rejected): admin.forwarding_ready()

    def test_status_requires_receipt_and_stop_uses_only_owned_link_delete(self):
        desired = admin.parse(fixture(0), POLICY)
        record = json.dumps({'rollout': 'applied', 'intended_sha256': admin.revision(desired)}).encode()
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            marker = Path(directory) / 'activation-owned.json'
            identity = {'interface': 'wg0', 'ifindex': 7, 'kind': 'wireguard', 'port': 51820, 'boot_id': 'fixture'}
            exists = [True]
            stack.enter_context(patch.object(admin, 'SCRATCH', directory))
            stack.enter_context(patch.object(admin, 'secure'))
            stack.enter_context(patch.object(admin, 'present', side_effect=lambda: exists[0]))
            stack.enter_context(patch.object(admin, 'live_identity', return_value=identity))
            stack.enter_context(patch.object(admin, 'live_peers', return_value={}))
            stack.enter_context(patch.object(admin, 'table_present', return_value=True))
            stack.enter_context(patch.object(admin.os.path, 'exists', return_value=True))
            real_read = admin.read
            stack.enter_context(patch.object(admin, 'read', side_effect=lambda path: real_read(path) if path.endswith('activation-owned.json') else record if path == admin.ROLLOUT else fixture(0)))
            events = []
            def run(argv, **kwargs):
                events.append(argv)
                if argv == ['/usr/sbin/ip', 'link', 'delete', 'wg0']: exists[0] = False
                return SimpleNamespace(stdout=b'active\n')
            stack.enter_context(patch.object(admin, 'run', side_effect=run))
            for receipt, expected in ((None, 'rollout_pending'), ({**identity, 'ifindex': 8}, 'rollout_pending'), (identity, 'applied')):
                if receipt is not None: marker.write_text(json.dumps(receipt))
                elif marker.is_file(): marker.unlink()
                with patch.object(admin, "forwarding_ready"):
                    self.assertEqual(admin.status(POLICY)['rollout'], expected)
            events.clear()
            admin.stop_owned()
            self.assertEqual(events, [['/usr/sbin/ip', 'link', 'delete', 'wg0']])
            self.assertFalse(marker.is_file())
            with patch.object(admin, "forwarding_ready"):
                self.assertNotEqual(admin.status(POLICY)['rollout'], 'applied')
            exists[0] = True
            with self.assertRaises(admin.Rejected): admin.stop_owned()
            self.assertEqual(events.count(['/usr/sbin/ip', 'link', 'delete', 'wg0']), 1)


class LiveOwnership(unittest.TestCase):
    identity = {'interface': 'wg0', 'ifindex': 41, 'kind': 'wireguard', 'port': 51820, 'boot_id': 'fixture-boot'}

    def test_stopped_foreign_replacement_blocks_assessment_and_wrapper(self):
        host = host_fixture()
        host.update(hub_policy={'data': POLICY}, table_owner={'data': POLICY}, boot_id='fixture-boot',
                    activation_owner={'data': self.identity}, wg_listen={'ok': True, 'stdout': '51820'})
        host['wg_definition'] = wg_definition_fixture(owned=True)
        host['listeners']['stdout'] = 'udp fixture port=51820 state=07'
        host['addresses']['stdout'] = '[{"ifname":"wg0"}]'
        for index, allowed in ((41, True), (42, False)):
            host['links'] = {'ok': True, 'stdout': json.dumps([{'ifname': 'wg0', 'ifindex': index, 'linkinfo': {'info_kind': 'wireguard'}}])}
            checks = probe.assess(host, POLICY['overlay_cidr'], '12345')
            self.assertEqual(checks['wg0_owner'], allowed)
            self.assertEqual(checks['udp_available'], allowed)
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            stack.enter_context(patch.object(admin, 'SCRATCH', directory))
            stack.enter_context(patch.object(admin, 'secure'))
            stack.enter_context(patch.object(admin, 'present', return_value=True))
            stack.enter_context(patch.object(admin, 'live_identity', return_value={**self.identity, 'ifindex': 42}))
            run = stack.enter_context(patch.object(admin, 'run'))
            marker = Path(directory) / 'activation-owned.json'
            marker.write_text(json.dumps(self.identity))
            for operation in (lambda: admin.sync(admin.parse(fixture(0), POLICY)),
                    lambda: admin.quiesce_revocation(admin.parse(fixture(0), POLICY)), admin.cleanup_activation,
                    admin.stop_owned, lambda: admin.execute('restart', POLICY), lambda: admin.execute('install', POLICY, fixture(0))):
                with self.assertRaises(admin.Rejected): operation()
            run.assert_not_called()
            self.assertTrue(marker.exists())
            marker.unlink()
            with self.assertRaises(admin.Rejected): admin.require_live_owner()


class PacketPaths(unittest.TestCase):
    destinations = [ipaddress.ip_network('10.77.0.0/24'), ipaddress.ip_network('192.0.2.1/32')]

    local = match({"fib": {"result": "type", "flags": ["daddr"]}}, "local")

    def safe(self, hook, expr):
        return probe.foreign_safe(policy(hook, expr), False, self.destinations)

    def test_tcp_shapes_need_preceding_relay_exclusion(self):
        shapes = [match({"payload": {"protocol": "tcp", "field": "dport"}}, 8080),
                  match({"payload": {"protocol": "ip", "field": "protocol"}}, "tcp"),
                  match({"meta": {"key": "l4proto"}}, "tcp")]
        for tcp in shapes:
            for destination in ('192.0.2.2', '10.77.0.2'):
                action = {"dnat": {"addr": destination, "port": 80}}
                self.assertFalse(self.safe('prerouting', [tcp, action]))
                self.assertTrue(self.safe('prerouting', [self.local, tcp, action]))
                self.assertFalse(self.safe('prerouting', [action, self.local, tcp]))
        self.assertFalse(self.safe('prerouting', [self.local, {"dnat": {"addr": '192.0.2.2'}}]))

    def test_called_chain_inherits_only_preceding_facts(self):
        tcp = match({"payload": {"protocol": "tcp", "field": "dport"}}, 8080)
        items = policy('prerouting', [self.local, {"jump": {"target": "ports"}}])
        items += [{"chain": {"family": "ip", "table": "fixture", "name": "ports"}},
                  {"rule": {"family": "ip", "table": "fixture", "chain": "ports", "expr": [tcp, {"dnat": {"addr": '192.0.2.2', "port": 80}}]}}]
        self.assertTrue(probe.foreign_safe(items, False, self.destinations))
        items[1]['rule']['expr'].reverse()
        self.assertFalse(probe.foreign_safe(items, False, self.destinations))
        guard = match({"payload": {"protocol": "ip", "field": "daddr"}}, '192.0.2.2')
        items = policy('forward', [{"jump": {"target": "deny"}}, guard])
        items += [{"chain": {"family": "ip", "table": "fixture", "name": "deny"}},
                  {"rule": {"family": "ip", "table": "fixture", "chain": "deny", "expr": [{"drop": None}]}}]
        self.assertFalse(probe.foreign_safe(items, False, self.destinations))
        items[1]['rule']['expr'].reverse()
        self.assertTrue(probe.foreign_safe(items, False, self.destinations))

    def test_reply_translations_and_unrelated_bridge_source(self):
        udp = match({"payload": {"protocol": "udp", "field": "sport"}}, 51820)
        for action in ({"snat": {"addr": '192.0.2.2', "port": 1234}}, {"masquerade": None}, {"mangle": {}}):
            self.assertFalse(self.safe('postrouting', [udp, action]))
        source = match({"payload": {"protocol": "ip", "field": "saddr"}}, {'prefix': {'addr': '192.0.2.0', 'len': 24}})
        self.assertFalse(self.safe('postrouting', [source, {"masquerade": None}]))
        source['match']['right'] = '198.51.100.0/24'
        self.assertTrue(self.safe('postrouting', [source, {"masquerade": None}]))
        for hook in ('output', 'postrouting'):
            destination = match({"payload": {"protocol": "ip", "field": "daddr"}}, '198.51.100.2')
            self.assertFalse(self.safe(hook, [destination, {"drop": None}]))

    def test_legacy_translation_and_docker_context(self):
        for rule in ('-A PREROUTING -p udp --dport 51820 -j DNAT --to-destination 192.0.2.2:1234',
                     '-A POSTROUTING -p udp --sport 51820 -j SNAT --to-source 192.0.2.2:1234',
                     '-A PREROUTING -p tcp --dport 8080 -j DNAT --to-destination 10.77.0.2:80'):
            raw = '*nat\n:PREROUTING ACCEPT [0:0]\n:POSTROUTING ACCEPT [0:0]\n' + rule + '\nCOMMIT\n'
            self.assertFalse(probe.legacy_safe(raw, self.destinations))
        raw = '*nat\n:PREROUTING ACCEPT [0:0]\n:PORTS - [0:0]\n-A PREROUTING -m addrtype --dst-type LOCAL -j PORTS\n-A PORTS -p tcp --dport 8080 -j DNAT --to-destination 192.0.2.2:80\nCOMMIT\n'
        self.assertTrue(probe.legacy_safe(raw, self.destinations))
        # Native Docker's actual published-port context: fib local -> chain -> tcp payload.
        # Its private bridge maps exclude wg0 and arbitrary public reply routes.
        items = policy('postrouting', [{'vmap': {'key': {'meta': {'key': 'iifname'}}, 'data': '@ports'}}])
        items += [{'map': {'family': 'ip', 'table': 'fixture', 'name': 'ports', 'type': 'ifname', 'map': 'verdict', 'elem': [['fixture-bridge', {'jump': {'target': 'masq'}}]]}},
                  {'chain': {'family': 'ip', 'table': 'fixture', 'name': 'masq'}},
                  {'rule': {'family': 'ip', 'table': 'fixture', 'chain': 'masq', 'expr': [{'masquerade': None}]}}]
        self.assertTrue(probe.foreign_safe(items, False, self.destinations, {'fixture-bridge'}))
        self.assertFalse(probe.foreign_safe(items, False, self.destinations))


class ServiceOwnership(unittest.TestCase):
    def check(self, host):
        return probe.assess(host, POLICY['overlay_cidr'], '12345')['policy_service']

    def owned(self):
        host = owned_policy(host_fixture())
        host['hub_policy'] = host['table_owner'] = {'data': POLICY}
        return host

    def test_foreign_service_before_any_mutation_and_owned_effective_recipe(self):
        self.assertTrue(self.check(host_fixture()))
        foreign = owned_policy(host_fixture())
        self.assertFalse(self.check(foreign))
        host = self.owned()
        self.assertTrue(self.check(host))
        for key, value in (('paths', ['/run/systemd/system/latchlane-nft.service']),
                ('dropins_present', True), ('unit_sha256', '0' * 64), ('helper_sha256', None)):
            bad = copy.deepcopy(host)
            bad['policy_recipe'][key] = value
            self.assertFalse(self.check(bad))
        for suffix in ('DropInPaths=/fixture/override\n', 'Names=latchlane-nft.service foreign.service\n',
                'ExecStart={ path=/fixture/foreign ; argv[]=/fixture/foreign ; ignore_errors=no ; }\n',
                'ExecStopPost={ path=/fixture/foreign ; }\n', 'EnvironmentFiles=/fixture/env\n'):
            bad = copy.deepcopy(host)
            bad['policy_recipe']['definition']['stdout'] += suffix
            self.assertFalse(self.check(bad))
        request = request_fixture()
        foreign['machine_hash'] = 'fixture'
        request['approved_target_sha256'] = hashlib.sha256(b'12345:fixture').hexdigest()
        with patch.object(installer, 'validate_request', return_value=ipaddress.ip_network(POLICY['overlay_cidr'])), patch.object(installer, 'module', return_value=SimpleNamespace(source_fingerprint=probe.source_fingerprint, policy_fingerprint=probe.policy_fingerprint, target_fingerprint=probe.target_fingerprint, wg_definition_safe=probe.wg_definition_safe, snapshot=lambda: foreign, assess=probe.assess)), patch.object(installer.os, 'geteuid', return_value=0), patch.object(installer, 'command') as command, patch.object(installer, 'mkdir') as mkdir:
            with self.assertRaisesRegex(installer.Blocked, 'mutable_host'): installer.install(request)
            command.assert_not_called()
            mkdir.assert_not_called()

    def test_partial_journal_and_recheck_after_daemon_reload_before_invocation(self):
        host = self.owned()
        host.pop('hub_policy')
        host.pop('table_owner')
        host['machine_hash'] = 'fixture'
        journal = {'schema_version': 1, 'target_sha256': hashlib.sha256(b'12345:fixture').hexdigest(),
                   'wg_policy': POLICY, 'pending': [probe.POLICY_UNIT]}
        host['install_journal'] = {'data': journal}
        self.assertTrue(self.check(host))
        journal['target_sha256'] = '0' * 64
        self.assertFalse(self.check(host))
        host = self.owned()
        host['policy_recipe']['definition']['stdout'] += 'ExecReload={ path=/fixture/foreign ; }\n'
        events = []
        fake = SimpleNamespace(source_fingerprint=probe.source_fingerprint, policy_fingerprint=probe.policy_fingerprint, target_fingerprint=probe.target_fingerprint, wg_definition_safe=probe.wg_definition_safe, snapshot=lambda: events.append('snapshot') or host)
        with patch.object(installer, 'command', side_effect=lambda argv, *a: events.append(argv) or SimpleNamespace(returncode=0)):
            with self.assertRaisesRegex(installer.Blocked, 'effective_policy'):
                installer.activate_policy(host, {}, True, True, fake)
        self.assertEqual(events[:2], [['/usr/bin/systemctl', 'daemon-reload'], 'snapshot'])
        self.assertFalse(any(isinstance(e, list) and 'latchlane-nft.service' in e for e in events))

    def test_protected_disk_hash_and_real_definition_collection(self):
        calls = []
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'public-unit'
            path.write_text('public dummy')
            path.chmod(0o644)
            original = Path.lstat
            def metadata(p):
                info = original(p)
                return root_metadata(info, (info.st_mode & ~0o022) if stat.S_ISDIR(info.st_mode) else info.st_mode)
            real_fstat = os.fstat
            with patch.object(probe.os, 'fstat', side_effect=lambda fd: root_metadata(real_fstat(fd))), patch.object(Path, 'lstat', metadata):
                self.assertEqual(probe.protected_bytes_hash(path), hashlib.sha256(path.read_bytes()).hexdigest())
                path.chmod(0o666)
                self.assertIsNone(probe.protected_bytes_hash(path))
                path.chmod(0o644)
                link = Path(directory) / 'link'
                link.symlink_to(path)
                self.assertIsNone(probe.protected_bytes_hash(link))
        with patch.object(probe, 'command', side_effect=lambda argv: calls.append(argv) or {'ok': True, 'stdout': ''}), patch.object(probe.os.path, 'lexists', return_value=False), patch.object(probe, 'protected_bytes_hash', return_value=None):
            facts = probe.policy_recipe()
        self.assertEqual(facts['paths'], [])
        self.assertIn('ExecReload', calls[0][-1])
        self.assertIn('Names', calls[0][-1])


class IPv4Proof(unittest.TestCase):
    destinations = [ipaddress.ip_network(POLICY['overlay_cidr']), ipaddress.ip_network('192.0.2.1/32')]

    def test_family_reachability_and_inventory(self):
        for family, expected in (('ip6', True), ('ip', False), ('inet', False), ('unknown', False)):
            host = host_fixture()
            items = [{'chain': {'family': family, 'table': 'fixture', 'name': 'forward', 'hook': 'forward', 'policy': 'drop'}}]
            host['nft']['stdout'] = json.dumps({'nftables': items})
            self.assertEqual(probe.assess(host, POLICY['overlay_cidr'], '12345')['foreign_policy'], expected)
            self.assertEqual(json.loads(host['nft']['stdout'])['nftables'], items)
        for key, expected in (('tables6', True), ('tables', False), ('unknown:filter', False)):
            host = host_fixture()
            host['before'][key if key in ('tables', 'tables6') else 'tables'] = host['after'][key if key in ('tables', 'tables6') else 'tables'] = 'filter\n'
            host['legacy'] = {key: {'ok': True, 'stdout': '*filter\n:FORWARD DROP [0:0]\nCOMMIT\n'}}
            self.assertEqual(probe.assess(host, POLICY['overlay_cidr'], '12345')['foreign_policy'], expected)

    def test_hook_direction_and_nested_chains(self):
        for hook, field, address, direction, op, expected in (
                ('prerouting', 'daddr', '10.77.0.0/24', 'oifname', '!=', False),
                ('input', 'daddr', '10.77.0.1', 'oifname', '!=', False),
                ('postrouting', 'saddr', '10.77.0.1', 'iifname', '!=', False),
                ('output', 'saddr', '10.77.0.1', 'iifname', '!=', False),
                ('prerouting', 'daddr', '10.77.0.0/24', 'iifname', '!=', True),
                ('postrouting', 'saddr', '10.77.0.0/24', 'oifname', '!=', True)):
            for nested in (False, True):
                expr = [match({'payload': {'protocol': 'ip', 'field': field}}, address),
                        match({'meta': {'key': direction}}, 'wg0', op), {'drop': None}]
                items = policy(hook, expr if not nested else [{'jump': {'target': 'nested'}}])
                if nested:
                    items += [{'chain': {'family': 'ip', 'table': 'fixture', 'name': 'nested'}},
                              {'rule': {'family': 'ip', 'table': 'fixture', 'chain': 'nested', 'expr': expr}}]
                self.assertEqual(probe.foreign_safe(items, False, self.destinations), expected, (hook, nested))
        self.assertFalse(probe.foreign_safe(policy('postrouting', [
            match({'meta': {'key': 'iifname'}}, 'wg0'), {'drop': None}]), False, self.destinations))
        # Positive ordinary interface names cannot select an absent direction;
        # but a real forwarding ingress must not be assumed absent at postrouting.
        for hook, direction, expected in (('prerouting', 'oifname', True), ('postrouting', 'iifname', False)):
            expr = [match({'payload': {'protocol': 'ip', 'field': 'daddr'}}, '10.77.0.0/24'),
                    match({'meta': {'key': direction}}, 'fixture0'), {'drop': None}]
            self.assertEqual(probe.foreign_safe(policy(hook, expr), False, self.destinations), expected)

    def test_maps_keep_originating_hook_for_negated_inner_direction(self):
        for hook, selector, absent, field in (('prerouting', 'iifname', 'oifname', 'daddr'),
                                             ('postrouting', 'oifname', 'iifname', 'saddr')):
            items = policy(hook, [match({'payload': {'protocol': 'ip', 'field': field}}, '10.77.0.1'),
                                  {'vmap': {'key': {'meta': {'key': selector}}, 'data': '@interfaces'}}])
            items += [{'map': {'family': 'ip', 'table': 'fixture', 'name': 'interfaces',
                              'type': 'ifname', 'map': 'verdict', 'elem': [['wg0', {'jump': {'target': 'nested'}}]]}},
                      {'chain': {'family': 'ip', 'table': 'fixture', 'name': 'nested'}},
                      {'rule': {'family': 'ip', 'table': 'fixture', 'chain': 'nested', 'expr': [
                          match({'meta': {'key': absent}}, 'wg0', '!='), {'drop': None}]}}]
            self.assertFalse(probe.foreign_safe(items, False, self.destinations))


class InertUFW(unittest.TestCase):

    def safe(self, host):
        return probe.assess(host, POLICY['overlay_cidr'], '12345')['global_loader']

    def test_specific_recipe_only(self):
        self.assertTrue(self.safe(inert_ufw_fixture()))
        for field, value in (('config', 'ENABLED=yes\n'), ('config', 'ENABLED=no\n. /fixture/script\n'),
                ('config', 'ENABLED=no\nENABLED=no\n'), ('config', None),
                ('definition', {'ok': True, 'stdout': 'Type=oneshot\n'}),
                ('version', {'ok': True, 'stdout': 'unknown'}),
                ('verify', {'ok': True, 'stdout': '??5??????   /lib/ufw/ufw-init\n'})):
            host = inert_ufw_fixture()
            host['ufw_recipe'][field] = value
            self.assertFalse(self.safe(host))
        host = inert_ufw_fixture()
        host['ufw_recipe']['verify']['stdout'] = '??5?????? c /etc/ufw/ufw.conf\n'
        self.assertTrue(self.safe(host))
        host = inert_ufw_fixture()
        host['ufw_recipe']['definition']['stdout'] = host['ufw_recipe']['definition']['stdout'].replace('NeedDaemonReload=no', 'NeedDaemonReload=yes')
        self.assertFalse(self.safe(host))
        for loader in ('global_nft', 'firewalld'):
            host = inert_ufw_fixture()
            host[loader] = host['ufw']
            self.assertFalse(self.safe(host))
        host = inert_ufw_fixture()
        host['nft']['stdout'] = json.dumps({'nftables': [{'chain': {'family': 'ip', 'table': 'filter', 'name': 'ufw-input'}}]})
        self.assertFalse(self.safe(host))
        host = inert_ufw_fixture()
        host['legacy'] = {'tables': {'ok': True, 'stdout': ':ufw-input - [0:0]\n'}}
        self.assertFalse(self.safe(host))

    def test_collector_uses_only_read_only_recipe_facts(self):
        facts = inert_ufw_fixture()['ufw_recipe']
        commands = []
        def command(argv):
            commands.append(argv)
            return facts['definition' if argv[0].endswith('systemctl') else
                         'version' if argv[0].endswith('dpkg-query') else 'verify']
        def metadata(path):
            mode = (stat.S_IFREG | 0o644) if path.name == 'ufw.conf' else (stat.S_IFDIR | 0o755)
            return SimpleNamespace(st_uid=0, st_mode=mode)
        with (patch.object(probe, 'command', side_effect=command),
              patch.object(Path, 'lstat', metadata),
              patch.object(probe, 'protected_read', return_value=(facts['config'].encode(), 0o644)) as contents):
            self.assertEqual(probe.ufw_recipe(), facts)
        contents.assert_called_once_with('/etc/ufw/ufw.conf')
        with (patch.object(probe, 'command', side_effect=command),
              patch.object(Path, 'lstat', return_value=SimpleNamespace(st_uid=1001, st_mode=stat.S_IFREG | 0o666)),
              patch.object(probe.os, 'open') as contents):
            commands.clear()
            self.assertIsNone(probe.ufw_recipe()['config'])
            contents.assert_not_called()
        self.assertEqual(commands, [
            ['/usr/bin/systemctl', 'show', 'ufw.service', '--property=FragmentPath,DropInPaths,Type,RemainAfterExit,Environment,EnvironmentFiles,ExecStart,NeedDaemonReload'],
            ['/usr/bin/dpkg-query', '-W', '-f=${Version}', 'ufw'],
            ['/usr/bin/dpkg', '--verify', 'ufw']])


class ReviewedAssets(unittest.TestCase):
    def test_local_expected_hash_follows_reviewed_source_and_rejects_changed_remote(self):
        host = owned_policy(host_fixture())
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ('host-probe.py', 'assets.json', 'wg0-policy.conf', 'latchlane-nft.service', 'latchlane-policy'):
                (root / name).write_bytes((HOST / name).read_bytes())
            (root / 'latchlane-policy').write_bytes((root / 'latchlane-policy').read_bytes() + b'# reviewed comment\n')
            local = load('host-probe')
            local.__file__ = str(root / 'host-probe.py')
            self.assertFalse(local.policy_recipe_safe(host, owned=True))
            host['policy_recipe']['helper_sha256'] = local.reviewed_asset_hash('/usr/local/sbin/latchlane-policy')
            self.assertTrue(local.policy_recipe_safe(host, owned=True))
            host['policy_recipe']['helper_sha256'] = '0' * 64
            self.assertFalse(local.policy_recipe_safe(host, owned=True))

    def test_stdin_collector_requires_no_adjacent_assets_or_repository(self):
        from types import ModuleType
        remote = ModuleType('stdin_probe')
        exec(compile((HOST / 'host-probe.py').read_bytes(), '<stdin>', 'exec'), remote.__dict__)
        self.assertNotIn('__file__', remote.__dict__)
        empty = {'ok': False, 'stdout': ''}
        off = {'ok': True, 'stdout': 'LoadState=not-found\nActiveState=inactive\nUnitFileState=\n'}
        with ExitStack() as stack:
            for name, value in (('ufw_recipe', {}), ('legacy_table_facts', {'tables': '', 'tables6': '', 'legacy_status': {'tables': 'read', 'tables6': 'read'}}), ('protected_bytes_hash', None), ('contents', ''), ('command', empty), ('identity', '12345'),
                    ('protected_fact', None), ('admin_key_access', False), ('forwarding_sources', {}),
                    ('module_ready', False), ('listener_inventory', empty), ('pending_wg_disk', {'safe': False, 'dropin_sha256': None}),
                    ('policy_recipe', {'unit_sha256': None, 'helper_sha256': None}), ('service', off)):
                stack.enter_context(patch.object(remote, name, return_value=value))
            stack.enter_context(patch.object(remote.shutil, 'which', return_value=None))
            stack.enter_context(patch.object(remote.pwd, 'getpwnam', side_effect=KeyError))
            stack.enter_context(patch.object(Path, 'exists', return_value=False))
            stack.enter_context(patch.object(Path, 'glob', return_value=[]))
            stack.enter_context(patch.object(remote.os.path, 'lexists', return_value=False))
            stack.enter_context(patch.object(remote, 'reviewed_asset_hash', side_effect=AssertionError('remote expected asset read')))
            with patch.object(Path, 'read_bytes', side_effect=AssertionError('unexpected asset read')):
                facts = remote.snapshot()
        self.assertEqual(facts['policy_recipe'], {'unit_sha256': None, 'helper_sha256': None})
        self.assertEqual(facts['wg_pending_disk'], {'safe': False, 'dropin_sha256': None})


class RoutingAndPolicyProof(unittest.TestCase):
    def test_only_stock_ipv4_rules_prove_routes(self):
        host = host_fixture()
        stock = json.loads(host['rules4']['stdout'])
        self.assertTrue(probe.assess(host, POLICY['overlay_cidr'], '12345')['routes'])
        for value in (None, {}, {'ok': False, 'stdout': json.dumps(stock)}, {'ok': True, 'stdout': 'invalid'},
                      {'ok': True, 'stdout': 'null'}, {'ok': True, 'stdout': '{}'},
                      *({'ok': True, 'stdout': json.dumps(rules)} for rules in (
                          stock[:2], stock + [stock[0]],
                          [*stock, {'priority': 10, 'src': '10.77.0.0/24', 'table': 100}],
                          [{**stock[0], 'priority': False}, *stock[1:]],
                          [{**stock[0], 'dst': '10.77.0.0/24'}, *stock[1:]],
                          [stock[0], {**stock[1], 'table': 100}, stock[2]]))):
            with self.subTest(value=value):
                host['rules4'] = value
                self.assertFalse(probe.assess(host, POLICY['overlay_cidr'], '12345')['routes'])
        del host['rules4']
        self.assertFalse(probe.assess(host, POLICY['overlay_cidr'], '12345')['routes'])

    def test_reserved_sysctl_collision_and_unrelated_file_control(self):
        name = '/etc/sysctl.d/90-latchlane.conf'
        own = 'net.ipv4.ip_forward = 1\n'
        for raw, expected in ((own, True), (own + 'vm.swappiness=10\n', False),
                              ('vm.swappiness=10\n', False), ('', False), (None, False)):
            host = host_fixture()
            host['sysctl_sources'] = {name: raw}
            self.assertEqual(probe.assess(host, POLICY['overlay_cidr'], '12345')['forwarding_persistence'], expected)
        self.assertTrue(probe.forwarding_safe({}))
        self.assertTrue(probe.forwarding_safe({'/etc/sysctl.d/20-fixture.conf': own + 'vm.swappiness=10\n'}))

    def test_quota_limits_and_unknown_semantics_survive_runtime_normalization(self):
        first = {'nftables': [{'metainfo': {'version': 'fixture'}},
            {'quota': {'family': 'inet', 'table': 'fixture', 'name': 'limit', 'bytes': 1000, 'used': 5, 'handle': 1}},
            {'rule': {'expr': [{'counter': {'packets': 1, 'bytes': 100}}, {'accept': None}]}}]}
        runtime = copy.deepcopy(first)
        runtime['nftables'][0]['metainfo']['version'] = 'runtime'
        runtime['nftables'][1]['quota'].update(used=500, handle=2)
        runtime['nftables'][2]['rule']['expr'][0]['counter'].update(packets=20, bytes=2000)
        self.assertEqual(probe.normalized(first), probe.normalized(runtime))
        limit = copy.deepcopy(first)
        limit['nftables'][1]['quota']['bytes'] = 2000
        self.assertNotEqual(probe.normalized(first), probe.normalized(limit))
        order = copy.deepcopy(first)
        order['nftables'][2]['rule']['expr'].reverse()
        self.assertNotEqual(probe.normalized(first), probe.normalized(order))
        verdict = copy.deepcopy(first)
        verdict['nftables'][2]['rule']['expr'][1] = {'drop': None}
        self.assertNotEqual(probe.normalized(first), probe.normalized(verdict))
        for name in ('bytes', 'packets', 'used', 'last', 'expires', 'handle'):
            self.assertNotEqual(probe.normalized({'unknown': {name: 1}}), probe.normalized({'unknown': {name: 2}}))
