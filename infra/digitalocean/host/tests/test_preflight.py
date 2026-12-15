"""Offline behavior controls; privileged guest gates remain separate."""

import hashlib
import datetime
import http.client
import io
import ipaddress
import json
import os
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
    http_response,
    HOST,
    POLICY,
    admin,
    hardening_evidence,
    host_fixture,
    installer,
    isolated_main,
    load,
    preflight,
    probe,
    request_fixture,
    rule,
    scratch_ssh_writer,
)
from types import SimpleNamespace
from unittest.mock import patch


class PreflightTests(unittest.TestCase):
    def test_cloud_tags_shapes_and_null_firewall_tags(self):
        class Cloud:
            tags = ['alpha']
            firewall_tags = ['alpha']
            direct = []
            def get(self, path):
                if path.endswith('/policy'):
                    return {'policy': {'droplet_id': 12345, 'backup_enabled': True,
                            'backup_policy': {'plan': 'weekly', 'weekday': 'SUN', 'hour': 0}}}
                return {'droplet': {'id': 12345, 'status': 'active', 'tags': self.tags, 'features': ['backups']}}
            def firewalls(self):
                return [{'id': 'fixture', 'tags': self.firewall_tags, 'droplet_ids': self.direct,
                         'inbound_rules': [rule()], 'status': 'succeeded', 'pending_changes': []},
                        {'id': 'unrelated', 'tags': None, 'droplet_ids': [], 'inbound_rules': []}]
        cloud = Cloud()
        self.assertTrue(all(preflight.inspect_cloud(cloud, '12345', 'fixture')[1].values()))
        cloud.firewall_tags, cloud.direct = None, [12345]
        self.assertTrue(all(preflight.inspect_cloud(cloud, '12345', 'fixture')[1].values()))
        for tags in ('alpha', None, [None], [1], {'alpha': True}):
            cloud.tags = tags
            with self.assertRaises(preflight.Blocked): preflight.inspect_cloud(cloud, '12345', 'fixture')
        cloud.tags = []
        for tags in ('alpha', [None], [1]):
            cloud.firewall_tags = tags
            with self.assertRaises(preflight.Blocked): preflight.inspect_cloud(cloud, '12345', 'fixture')

    def test_health_identity_and_actual_preflight_gate(self):
        one = 'https://one.example.invalid'
        equivalent = 'https://ONE.example.invalid:443/#ignored'
        self.assertEqual(preflight.website_target(one), preflight.website_target(equivalent))
        for bad in ('https://one.example.invalid:bad/', 'https://one.example.invalid:65536/',
                    'https://one.example.invalid:0/', 'https://one.example.invalid:/',
                    'https:///missing', 'https://user@one.example.invalid/', 'https://one.example.invalid/\n'):
            with self.assertRaises((preflight.Blocked, ValueError)): preflight.website_target(bad)
        cases = json.loads((HOST.parent / 'testdata/input-cases.json').read_bytes())
        inputs = {**cases['parity_no_alerts'], **cases['parity_existing']}
        host = host_fixture()
        host.update(machine_hash='fixture', owner_identity={'uid': 1002, 'user': 'fixture-owner'},
                    owner_nonroot_key_login=True, recovery_key_login=True, ssh_context={'user': 'fixture-owner'})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original = root / 'inputs'
            original.write_text(json.dumps(inputs))
            for index, (urls, responses, expected) in enumerate((([one, one], [], 1), ([one, equivalent], [], 1),
                    ([one, 'https://two.example.invalid/'], [200, 200], 0),
                    ([one, 'https://two.example.invalid/'], [200, 503], 1),
                    ([one, 'https://two.example.invalid/'], [200, 302], 1))):
                calls = []
                def open_url(request, **kwargs):
                    calls.append(request.full_url)
                    return http_response(responses[len(calls)-1])
                argv = ['preflight', '--hub-ssh', 'fixture', '--droplet-id', '12345', '--firewall-id', 'fixture',
                        '--inputs', str(original), '--validation', 'fixture', '--evidence-dir', str(root / ('evidence-' + str(index)))]
                for url in urls: argv += ['--website-url', url]
                with ExitStack() as stack:
                    for name, value in (('effective_inputs', inputs), ('inspect_cloud', ({}, {})), ('host_probe', host)):
                        stack.enter_context(patch.object(preflight.inputs_boundary if name == 'effective_inputs' else preflight, 'effective' if name == 'effective_inputs' else name, return_value=value))
                    stack.enter_context(patch.object(preflight.urllib.request, 'build_opener', return_value=SimpleNamespace(open=open_url)))
                    stack.enter_context(patch.object(preflight.sys, 'argv', argv))
                    stack.enter_context(patch.object(preflight.sys, 'stdout', io.StringIO()))
                    stack.enter_context(patch.dict(os.environ, {'DIGITALOCEAN_TOKEN': 'synthetic-test-token'}))
                    self.assertEqual(isolated_main(preflight), expected)
                self.assertEqual(len(calls), len(responses))

    def test_owner_grant_probe_and_fresh_frame_fail_closed(self):
        for stdout, code, full in ((b'    (ALL) NOPASSWD: ALL\n', 0, True),
                (b'    (root) NOPASSWD: ALL\n', 0, True),
                (b'    (ALL : ALL) NOPASSWD: ALL\n', 0, True),
                (b'(root) NOPASSWD: /usr/bin/python3 -I -\n', 0, False),
                (b'unknown', 0, False), (b'\xff\n(ALL) NOPASSWD: ALL\n', 0, False), (b'(ALL) NOPASSWD: ALL\n', 1, False),
                (b'x' * 65537, 0, False)):
            output = io.StringIO()
            with patch.object(subprocess, 'run', return_value=SimpleNamespace(returncode=code, stdout=stdout)) as run, patch('sys.stdout', output):
                exec(compile(preflight.OWNER_GRANT_PROBE, '<owner grant>', 'exec'), {})
            self.assertEqual(output.getvalue(), 'full\n' if full else 'unknown\n')
            self.assertEqual(run.call_args.args[0], ['/usr/bin/sudo', '-n', '-l'])
        for uid, user, grant, accepted in ((1002, 'fixture-owner', 'full', True),
                (1002, 'fixture-owner', 'unknown', False), (1002, 'fixture-owner', 'invalid', False),
                (0, 'root', 'unknown', True), (1001, 'latchlane-admin', 'full', False)):
            raw = f'{uid}\n{user}\n192.0.2.1 40000 192.0.2.2 22\n{grant}\n'.encode() + json.dumps(host_fixture()).encode()
            with patch.object(preflight.subprocess, 'run', return_value=SimpleNamespace(returncode=0, stdout=raw)):
                self.assertEqual(preflight.host_probe('fixture')['recovery_key_login'], accepted)
        output = io.StringIO()
        with patch.object(subprocess, 'run', side_effect=subprocess.TimeoutExpired('fixed sudo', 20)), patch('sys.stdout', output):
            exec(compile(preflight.OWNER_GRANT_PROBE, '<owner grant>', 'exec'), {})
        self.assertEqual(output.getvalue(), 'unknown\n')

    def test_complete_connection_captured_before_sudo(self):
        host = host_fixture()
        host['admin'] = {'present': True, 'uid': 1001}
        for uid, allowed in ((1001, False), (1002, True)):
            raw = f'{uid}\nfixture-owner\n192.0.2.1 40000 192.0.2.2 22\nfull\n'.encode() + json.dumps(host).encode()
            with patch.object(preflight.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, raw)) as run:
                result = preflight.host_probe('fixture')
                self.assertEqual(result['owner_nonroot_key_login'], allowed)
                self.assertEqual(result['ssh_context']['lport'], '22')
                self.assertIn('"$SSH_CONNECTION"', run.call_args.args[0][-1])
        request = hardening_evidence()
        contexts = []

        def command(argv):
            if 'show' in argv:
                return subprocess.CompletedProcess(argv, 0, b'inactive\n')
            if '-C' in argv:
                contexts.append(argv[-1])
                self.assertIn('laddr=', argv[-1])
                self.assertIn('lport=22', argv[-1])
            return subprocess.CompletedProcess(argv, 0, b'permitrootlogin no\npasswordauthentication no\nkbdinteractiveauthentication no\n')
        with patch.object(installer, 'conditional_authentication_safe'), patch.object(installer, 'ssh_startup', return_value=[]), patch.object(Path, 'exists', return_value=False), patch.object(installer, 'command', side_effect=command):
            with scratch_ssh_writer(atomic=lambda *args: True) as ssh_writer:
                installer.harden(request, ssh_writer)
        self.assertEqual(len(contexts), 8)

    def test_nullable_firewall_and_legacy_queue(self):
        class Cloud:
            def get(self, path):
                if path.endswith("policy"):
                    return {"policy": {}}
                return {"droplet": {"id": 12345, "status": "active", "tags": ["fixture"], "features": []}}
            def firewalls(self):
                return [{"id": "intended", "droplet_ids": None, "tags": ["fixture"], "inbound_rules": [rule()], "status": "succeeded", "pending_changes": []}, {"id": "other", "droplet_ids": [12345], "tags": [], "inbound_rules": None}]
        _, checks = preflight.inspect_cloud(Cloud(), "12345", "intended")
        self.assertTrue(checks["udp_covered"])
        for target in ("DROP", "REJECT", "QUEUE", "NFQUEUE", "UNKNOWN"):
            host = host_fixture()
            host["before"]["tables"] = host["after"]["tables"] = "filter\n"
            host["legacy"] = {"tables": {"ok": True, "stdout": "*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p udp --dport 51820 -j " + target + "\nCOMMIT\n"}}
            self.assertFalse(probe.assess(host, POLICY["overlay_cidr"], "12345")["foreign_policy"])

    def test_intended_firewall_must_be_fully_applied(self):
        class Cloud:
            status, pending = "succeeded", []
            def get(self, path):
                if path.endswith("policy"):
                    return {"policy": {"droplet_id": 12345, "backup_enabled": True, "backup_policy": {"plan": "weekly", "weekday": "SUN", "hour": 20}}}
                return {"droplet": {"id": 12345, "status": "active", "tags": [], "features": ["backups"]}}
            def firewalls(self):
                return [{"id": "fixture", "droplet_ids": [12345], "tags": [], "inbound_rules": [rule()], "status": self.status, "pending_changes": self.pending}]
        cloud = Cloud()
        self.assertTrue(preflight.inspect_cloud(cloud, "12345", "fixture")[1]["udp_covered"])
        for status, pending in (("waiting", []), ("failed", []), (None, []), ("succeeded", [{"droplet_id": 12345, "removing": False, "status": "waiting"}]), ("succeeded", None)):
            cloud.status, cloud.pending = status, pending
            self.assertFalse(preflight.inspect_cloud(cloud, "12345", "fixture")[1]["udp_covered"])

    def test_missing_nft_only_blocks_firewall_checks(self):
        host = host_fixture()
        host["nft"] = {"ok": False, "stdout": ""}
        checks = probe.assess(host, POLICY["overlay_cidr"], "12345")
        self.assertTrue(all(checks[k] for k in ("routes", "wg0_owner", "udp_available")))
        self.assertFalse(checks["foreign_policy"])

    def test_port_and_source_coverage(self):
        for ports in ("51820", "50000-60000", "0"):
            self.assertTrue(preflight.covers_udp(rule(ports)))
        self.assertTrue(preflight.covers_udp(rule(addresses=["0.0.0.0/1", "128.0.0.0/1"])))
        for addresses in (["192.0.2.0/24"], [], ["::/0"]):
            self.assertFalse(preflight.covers_udp(rule(addresses=addresses)))
        for ports in ("", "all", "65536", "60000-50000"):
            with self.assertRaises(preflight.Blocked):
                preflight.covers_udp(rule(ports))
        self.assertFalse(preflight.covers_udp(rule("53")))
        unknown = rule()
        unknown["action"] = "deny"
        with self.assertRaises(preflight.Blocked):
            preflight.covers_udp(unknown)

    def test_get_only_whitelist_and_redirect(self):
        cloud = preflight.Cloud("synthetic-test-token")
        for path in ("https://example.invalid", "/v2/droplets/12345/actions", "/v2/firewalls/private/rules"):
            with self.assertRaises(preflight.Blocked):
                cloud.get(path)
        with self.assertRaises(preflight.Blocked):
            preflight.NoRedirect().redirect_request(None, None, 302, "", {}, "https://example.invalid")

    def test_pagination_and_incomplete_enumeration(self):
        cloud = preflight.Cloud("synthetic-test-token")
        pages = [{"firewalls": [{"id": "first"}], "meta": {"total": 2}, "links": {"pages": {"next": preflight.BASE + "/v2/firewalls?page=2&per_page=200"}}},
                 {"firewalls": [{"id": "second"}], "meta": {"total": 2}, "links": {}}]
        with patch.object(cloud, "get", side_effect=pages) as get:
            self.assertEqual(len(cloud.firewalls()), 2)
            self.assertEqual(get.call_count, 2)
        with patch.object(cloud, "get", return_value={"firewalls": [], "meta": {"total": 2}}):
            with self.assertRaises(preflight.Blocked):
                cloud.firewalls()

    def test_intended_firewall_not_union_and_backup_schedule(self):
        class Fake:
            def get(self, path):
                if path.endswith("policy"):
                    return {"policy": {"droplet_id": 12345, "backup_enabled": True, "backup_policy": {"plan": "weekly", "weekday": "SUN", "hour": 20}}}
                return {"droplet": {"id": 12345, "status": "active", "features": ["backups"], "tags": ["unrelated-fixture"]}}
            def firewalls(self):
                return [{"id": "intended", "status": "succeeded", "pending_changes": [], "droplet_ids": [12345], "tags": [], "inbound_rules": [rule("53")]},
                        {"id": "other", "droplet_ids": [], "tags": ["unrelated-fixture"], "inbound_rules": [rule()]}]
        evidence, checks = preflight.inspect_cloud(Fake(), "12345", "intended")
        self.assertTrue(checks["intended_firewall_applies"])
        self.assertFalse(checks["udp_covered"])
        self.assertTrue(checks["weekly_backups"])
        self.assertEqual(len(evidence["applicable"]), 2)

    def test_protected_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            os.chmod(directory, 0o700)
            path = preflight.owner_directory(directory)
            preflight.protected_write(path, "report.json", {"passed": False})
            self.assertEqual((path / "report.json").stat().st_mode & 0o777, 0o600)

    def test_no_cloud_credentials_or_global_firewall_mutations(self):
        text = (HOST / "install-host.py").read_text()
        for forbidden in ("DIGITALOCEAN_TOKEN", "flush ruleset", "/etc/nftables.conf", '"restart", "ssh', '"restart", "docker'):
            self.assertNotIn(forbidden, text)
        self.assertIn('"reload", "ssh.service"', text)

    def test_cloud_failure_still_records_protected_block_report(self):
        import io
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            public = json.loads((HOST.parent / "testdata/input-cases.json").read_text())
            inputs = root / "inputs.json"
            inputs.write_text(json.dumps({**public["parity_no_alerts"], **public["parity_existing"]}))
            validation = root / "validation"
            validation.write_text(json.dumps({"inputs_sha256": hashlib.sha256(inputs.read_bytes()).hexdigest(), "effective_inputs": json.loads(inputs.read_bytes())}))
            validation.chmod(0o600)
            evidence = root / "evidence"
            argv = ["preflight.py", "--hub-ssh", "fixture", "--droplet-id", "12345", "--firewall-id", "fixture", "--inputs", str(inputs), "--validation", str(validation), "--evidence-dir", str(evidence), "--website-url", "https://one.example.invalid/", "--website-url", "https://two.example.invalid/", "--summary-only"]
            with patch.object(preflight.sys, "argv", argv), patch.dict(os.environ, {"DIGITALOCEAN_TOKEN": "synthetic-test-token"}), patch.object(preflight, "inspect_cloud", side_effect=preflight.Blocked("credential-bearing-error")), patch.object(preflight.sys, "stdout", new_callable=io.StringIO) as output:
                self.assertEqual(isolated_main(preflight), 1)
                self.assertNotIn("credential-bearing", output.getvalue())
            report = json.loads((evidence / "report.json").read_bytes())
            self.assertFalse(report["passed"])
            self.assertEqual(report["blocked_stage"], "cloud_inspection")
            self.assertEqual((evidence / "report.json").stat().st_mode & 0o777, 0o600)

    def test_cloud_schedule_enums_and_nested_shapes(self):
        class Cloud:
            schedule = {'plan': 'weekly', 'weekday': 'SUN', 'hour': 20}
            def get(self, path):
                if path.endswith('policy'):
                    return {'policy': {'droplet_id': 12345, 'backup_enabled': True, 'backup_policy': self.schedule}}
                return {'droplet': {'id': 12345, 'status': 'active', 'tags': [], 'features': ['backups']}}
            def firewalls(self): return []
        cloud = Cloud()
        self.assertTrue(preflight.inspect_cloud(cloud, '12345', 'fixture')[1]['weekly_backups'])
        for weekday, hour in (('garbage', 20), ('sun', 20), ('SUN', True), ('SUN', 1), ('SUN', 23), ('SUN', 99)):
            cloud.schedule = {'plan': 'weekly', 'weekday': weekday, 'hour': hour}
            self.assertFalse(preflight.inspect_cloud(cloud, '12345', 'fixture')[1]['weekly_backups'])
        for schedule in (None, [], 'unknown'):
            cloud.schedule = schedule
            with self.assertRaises(preflight.Blocked): preflight.inspect_cloud(cloud, '12345', 'fixture')
        for value in ({'links': None}, {'links': {'pages': None}}, {'links': []}):
            real = preflight.Cloud('synthetic-test-token')
            with patch.object(real, 'get', return_value={'firewalls': [], 'meta': {'total': 0}, **value}):
                with self.assertRaises(preflight.Blocked): real.firewalls()

    def test_null_cloud_policy_writes_protected_block_report(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original = root / 'inputs'
            original.write_bytes(b'{}')
            inputs = {'target': 'existing', 'existing_droplet_id': '12345'}
            class Cloud:
                def get(self, path):
                    if path.endswith('policy'): return {'policy': {'backup_policy': None}}
                    return {'droplet': {'id': 12345, 'status': 'active'}}
                def firewalls(self): return []
            argv = ['preflight', '--hub-ssh', 'fixture', '--droplet-id', '12345', '--firewall-id', 'fixture', '--inputs', str(original), '--validation', str(root / 'validation'), '--evidence-dir', str(root / 'evidence')]
            with patch.object(preflight.inputs_boundary, 'effective', return_value=inputs), patch.object(preflight, 'Cloud', return_value=Cloud()), patch.dict(preflight.os.environ, {'DIGITALOCEAN_TOKEN': 'synthetic-test-token'}), patch.object(preflight.sys, 'argv', argv), patch.object(preflight.sys, 'stdout', io.StringIO()) as out:
                self.assertEqual(isolated_main(preflight), 1)
            self.assertFalse(json.loads((root / 'evidence/report.json').read_bytes())['passed'])
            self.assertEqual(json.loads(out.getvalue())['error'], 'preflight_blocked')

    def test_covering_firewall_pending_or_failed_preserves_configured_rule(self):
        class Cloud:
            def get(self, path):
                if path.endswith('/policy'):
                    return {'policy': {'droplet_id': 12345, 'backup_enabled': True,
                        'backup_policy': {'plan': 'weekly', 'weekday': 'SUN', 'hour': 0}}}
                return {'droplet': {'id': 12345, 'status': 'active', 'features': ['backups'], 'tags': []}}
            def firewalls(self):
                return [{'id': 'fixture', 'droplet_ids': [12345], 'tags': [], 'inbound_rules': [rule()],
                         'status': state, 'pending_changes': []}]
        for state in ('waiting', 'failed'):
            cloud = Cloud()
            before = cloud.firewalls()
            self.assertTrue(preflight.covers_udp(before[0]['inbound_rules'][0]))
            _, checks = preflight.inspect_cloud(cloud, '12345', 'fixture')
            self.assertTrue(checks['intended_firewall_applies'])
            self.assertFalse(checks['udp_covered'])
            self.assertEqual(before, cloud.firewalls())

    def test_actual_preflight_report_request_root_install_only_and_caller_guard(self):
        cases = json.loads((HOST.parent / 'testdata/input-cases.json').read_bytes())
        inputs = {**cases['parity_no_alerts'], **cases['parity_existing']}
        host = host_fixture()
        host.update(machine_hash='fixture', owner_identity={'uid': 0, 'user': 'root'},
                    recovery_key_login=True, owner_nonroot_key_login=False,
                    ssh_context={'user': 'root', 'host': 'fixture', 'addr': '192.0.2.1', 'laddr': '192.0.2.2', 'lport': '22'})
        prepare = load('prepare-install')
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            root = Path(directory)
            original, validation, output = root / 'inputs', root / 'validation', root / 'request'
            original.write_text(json.dumps(inputs))
            validation.write_text(json.dumps({'inputs_sha256': hashlib.sha256(original.read_bytes()).hexdigest(), 'effective_inputs': inputs}))
            validation.chmod(0o600)
            stack.enter_context(patch.dict(os.environ, {'DIGITALOCEAN_TOKEN': 'synthetic-test-token'}))
            stack.enter_context(patch.object(preflight, 'inspect_cloud', return_value=({}, dict.fromkeys(('weekly_backups', 'udp_covered', 'intended_firewall_applies'), True))))
            stack.enter_context(patch.object(preflight, 'host_probe', return_value=host))
            stack.enter_context(patch.object(preflight.urllib.request, 'build_opener', return_value=SimpleNamespace(open=lambda *a, **k: http_response())))
            stack.enter_context(patch.object(preflight.sys, 'stdout', io.StringIO()))
            stack.enter_context(patch.object(preflight.sys, 'argv', ['preflight', '--hub-ssh', 'fixture', '--droplet-id', '12345',
                '--firewall-id', 'fixture', '--inputs', str(original), '--validation', str(validation),
                '--evidence-dir', str(root / 'evidence'), '--website-url', 'https://one.example.invalid', '--website-url', 'https://two.example.invalid']))
            self.assertEqual(isolated_main(preflight), 0)
            report = root / 'evidence/report.json'
            actual = json.loads(report.read_bytes())
            self.assertTrue(actual['passed'])
            self.assertTrue(actual['recovery_key_login'])
            self.assertFalse(actual['owner_nonroot_key_login'])
            with patch.object(prepare.sys, 'argv', ['prepare', '--inputs', str(original), '--validation', str(validation),
                    '--report', str(report), '--output', str(output), '--restrict-admin']):
                self.assertEqual(isolated_main(prepare), 0)
            request = json.loads(output.read_bytes())
            installer.validate_request(request)
            with patch.object(installer, 'module', side_effect=lambda name: probe if name == 'host-probe' else admin), patch.object(probe, 'snapshot', return_value=host), patch.object(installer.os, 'geteuid', return_value=0), patch.object(installer.pwd, 'getpwnam', return_value=SimpleNamespace(pw_uid=0)), patch.object(installer.pwd, 'getpwuid', return_value=SimpleNamespace(pw_name='root')), patch.object(installer, 'ssh_startup', side_effect=installer.Blocked('stock_caller_guard')) as caller, patch.object(installer, 'mkdir') as mkdir, patch.object(installer, 'command') as command:
                with self.assertRaisesRegex(installer.Blocked, 'stock_caller_guard'): installer.install(request)
                caller.assert_called_once()
                mkdir.assert_not_called()
                command.assert_not_called()
            request['action'] = 'harden'
            with self.assertRaises(installer.Blocked): installer.validate_request(request)

    def test_actual_fresh_probe_request_and_installer_owner_validation(self):
        host = host_fixture()
        raw = json.dumps(host).encode()
        for uid, user, recovery, nonroot in ((0, 'root', True, False), (1002, 'fixture-owner', True, True),
                (1001, 'latchlane-admin', False, False), (1002, 'root', False, False), (0, 'fixture-owner', False, False)):
            output = str(uid).encode() + b'\n' + user.encode() + b'\n192.0.2.1 50000 192.0.2.2 22\nfull\n' + raw
            with patch.object(preflight.subprocess, 'run', return_value=SimpleNamespace(returncode=0, stdout=output)) as run:
                result = preflight.host_probe('fixture')
                self.assertEqual(result['recovery_key_login'], recovery)
                self.assertEqual(result['owner_nonroot_key_login'], nonroot)
                argv = run.call_args.args[0]
                self.assertIn('ControlPath=none', argv)
                self.assertIn('StrictHostKeyChecking=yes', argv)
                self.assertIn('PreferredAuthentications=publickey', argv)
        request = request_fixture()
        report = request['preflight']
        report.update(owner_identity={'uid': 0, 'user': 'root'}, recovery_key_login=True, owner_nonroot_key_login=False)
        report['ssh_context']['user'] = 'root'
        with patch.object(installer, 'source_digest', return_value=request['approved_source_sha256']), patch.object(installer.os, 'geteuid', return_value=0), patch.object(installer.pwd, 'getpwnam', return_value=SimpleNamespace(pw_uid=0)), patch.object(installer.pwd, 'getpwuid', return_value=SimpleNamespace(pw_name='root')), patch.object(installer, 'command') as command:
            installer.validate_request(request)
            installer.verify_owner(host, request)
            command.assert_not_called()
            request['action'] = 'harden'
            with self.assertRaises(installer.Blocked): installer.validate_request(request)
            with self.assertRaises(installer.Blocked): installer.verify_owner(host, request)
            request['action'] = 'install'
            report['owner_identity']['user'] = 'fixture-owner'
            with self.assertRaises(installer.Blocked): installer.verify_owner(host, request)
        # A nonroot account still needs a distinct identity and full NOPASSWD repair.
        request = request_fixture()
        with patch.object(installer.os, 'geteuid', return_value=0), patch.object(installer.pwd, 'getpwnam', return_value=SimpleNamespace(pw_uid=1002)), patch.object(installer, 'command', return_value=SimpleNamespace(stdout=b'(ALL) ALL\n')):
            with self.assertRaisesRegex(installer.Blocked, 'full_repair'): installer.verify_owner(host, request)

    def test_real_redirect_handler_never_opens_target(self):
        calls = []
        class Transport(urllib.request.HTTPHandler):
            def http_open(self, request):
                calls.append(request.full_url)
                headers = Message()
                headers['Location'] = 'http://target.example.invalid/'
                response = urllib.response.addinfourl(io.BytesIO(b''), headers, request.full_url, 302)
                response.msg = 'Found'
                self.response = response
                return response
        transport = Transport()
        opener = urllib.request.build_opener(preflight.NoRedirect(), urllib.request.ProxyHandler({}), transport)
        with self.assertRaises(preflight.Blocked):
            opener.open('http://source.example.invalid/')
        transport.response.close()
        self.assertEqual(calls, ['http://source.example.invalid/'])


class Capture(unittest.TestCase):
    def setup_capture(self, root, stack):
        cases = json.loads((HOST.parent / 'testdata/input-cases.json').read_bytes())
        inputs = {**cases['parity_no_alerts'], **cases['parity_existing']}
        original, validation = root / 'inputs', root / 'validation'
        original.write_text(json.dumps(inputs))
        validation.write_text(json.dumps({'inputs_sha256': hashlib.sha256(original.read_bytes()).hexdigest(), 'effective_inputs': inputs}))
        validation.chmod(0o600)
        host = host_fixture()
        host.update(machine_hash='fixture', owner_identity={'uid': 1002, 'user': 'fixture-owner'},
                    recovery_key_login=True, owner_nonroot_key_login=True,
                    ssh_context=request_fixture()['preflight']['ssh_context'])
        stack.enter_context(patch.dict(os.environ, {'DIGITALOCEAN_TOKEN': 'synthetic-test-token'}))
        # Stub every external boundary, including the full local collector.
        stack.enter_context(patch.object(probe, 'snapshot', side_effect=AssertionError('host collector forbidden')))
        stack.enter_context(patch.object(preflight, 'host_probe', return_value=host))
        cloud = stack.enter_context(patch.object(preflight, 'inspect_cloud', return_value=({'capture': 'first'}, dict.fromkeys(('intended_firewall_applies', 'udp_covered', 'weekly_backups'), True))))
        opener = stack.enter_context(patch.object(preflight.urllib.request, 'build_opener', return_value=SimpleNamespace(open=lambda *a, **k: http_response())))
        output = stack.enter_context(patch.object(preflight.sys, 'stdout', io.StringIO()))
        argv = ['preflight', '--hub-ssh', 'fixture', '--droplet-id', '12345', '--firewall-id', 'fixture', '--inputs', str(original), '--validation', str(validation), '--website-url', 'https://one.example.invalid', '--website-url', 'https://two.example.invalid']
        def capture(directory, extra=None):
            with patch.object(preflight.sys, 'argv', argv + ['--evidence-dir', str(directory)] + (extra or [])):
                return isolated_main(preflight)
        return capture, cloud, opener, original, validation, output

    def test_capture_start_expiry_health_evidence_and_final_publication(self):
        real_datetime = datetime.datetime
        for phase in ('short', 'health', 'evidence', 'report-write'):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
                root = Path(directory)
                capture, cloud, opener, original, validation, output = self.setup_capture(root, stack)
                clock = [real_datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)]
                started = clock[0]
                class Clock(real_datetime):
                    @classmethod
                    def now(cls, tz=None):
                        return clock[0]
                stack.enter_context(patch.object(preflight.datetime, 'datetime', Clock))
                real_health, real_write, real_fsync = preflight.complete_health, preflight.protected_write, os.fsync
                def health(response):
                    clock[0] += datetime.timedelta(seconds=930 if phase == 'health' else 10)
                    return real_health(response)
                def write(path, name, value):
                    if phase == 'report-write' and name == 'report.json' and value.get('passed'):
                        def fsync(fd):
                            real_fsync(fd)
                            clock[0] += datetime.timedelta(seconds=1860)
                        with patch.object(preflight.os, 'fsync', side_effect=fsync):
                            return real_write(path, name, value)
                    result = real_write(path, name, value)
                    if phase == 'evidence' and name == 'websites.json':
                        clock[0] += datetime.timedelta(seconds=1860)
                    return result
                stack.enter_context(patch.object(preflight, 'complete_health', side_effect=health))
                stack.enter_context(patch.object(preflight, 'protected_write', side_effect=write))
                self.assertEqual(capture(root / 'capture'), 0 if phase == 'short' else 1)
                report = json.loads((root / 'capture/report.json').read_bytes())
                self.assertEqual(report['timestamp'], started.isoformat())
                self.assertEqual(report['passed'], phase == 'short')
                if phase == 'short':
                    request = request_fixture()
                    request['preflight'] = report
                    for key in ('source', 'inputs', 'target'):
                        request['approved_' + key + '_sha256'] = report[key + '_sha256']
                    installer.validate_request(request)
                    clock[0] = started + datetime.timedelta(seconds=1860)
                    with self.assertRaisesRegex(installer.Blocked, 'stale_preflight'):
                        installer.validate_request(request)

    def test_two_captures_hash_bound_reuse_and_interruption_preserve_first(self):
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            root = Path(directory)
            capture, cloud, opener, original, validation, output = self.setup_capture(root, stack)
            first, second = root / 'first', root / 'second'
            self.assertEqual(capture(first), 0)
            previous = {p.name: p.read_bytes() for p in first.iterdir()}
            report = json.loads(previous['report.json'])
            self.assertEqual(report['evidence_sha256'], {name: hashlib.sha256(previous[name]).hexdigest() for name in report['evidence']})
            cloud.return_value = ({'capture': 'second'}, cloud.return_value[1])
            self.assertEqual(capture(second), 0)
            self.assertNotEqual((first / 'cloud.json').read_bytes(), (second / 'cloud.json').read_bytes())
            for extra in (None, ['--validation', str(root / 'missing')]):
                self.assertEqual(capture(first, extra), 1)
                self.assertEqual({p.name: p.read_bytes() for p in first.iterdir()}, previous)
            cloud.side_effect = http.client.BadStatusLine('sensitive raw protocol')
            self.assertEqual(capture(root / 'protocol'), 1)
            self.assertFalse(json.loads((root / 'protocol/report.json').read_bytes())['passed'])
            self.assertNotIn('sensitive', output.getvalue())
            cloud.side_effect = None
            real_write = preflight.protected_write
            def interrupted(directory, name, value):
                if name == 'report.json': raise KeyboardInterrupt()
                return real_write(directory, name, value)
            with patch.object(preflight, 'protected_write', side_effect=interrupted):
                with self.assertRaises(KeyboardInterrupt): capture(root / 'interrupted')
            self.assertFalse((root / 'interrupted/report.json').exists())
            self.assertEqual(capture(root / 'interrupted'), 1)
            self.assertEqual({p.name: p.read_bytes() for p in first.iterdir()}, previous)
            prepare = load('prepare-install')
            argv = ['prepare', '--inputs', str(original), '--validation', str(validation), '--report', str(first / 'report.json'), '--output', str(root / 'request')]
            with patch.object(prepare.sys, 'argv', argv): self.assertEqual(isolated_main(prepare), 0)
            (first / 'cloud.json').write_text('{}')  # Deliberately tamper only with scratch evidence.
            with patch.object(prepare.sys, 'argv', argv[:-1] + [str(root / 'tampered-request')]): self.assertEqual(isolated_main(prepare), 1)

    def test_cloud_protocol_and_health_truncation_are_sanitized(self):
        cloud = preflight.Cloud('synthetic-test-token')
        for error in (http.client.BadStatusLine('sensitive'), http.client.IncompleteRead(b'sensitive', 10)):
            cloud.opener = SimpleNamespace(open=lambda *a, **k: (_ for _ in ()).throw(error))
            with self.assertRaisesRegex(preflight.Blocked, '^cloud_read_failed$'): cloud.get('/v2/droplets/12345')
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            root = Path(directory)
            capture, cloud, opener, original, validation, output = self.setup_capture(root, stack)
            opener.return_value = SimpleNamespace(open=lambda *a, **k: http_response(headers=b"Content-Length: 5\r\n", body=b""))
            self.assertEqual(capture(root / 'truncated'), 1)
            report = json.loads((root / 'truncated/report.json').read_bytes())
            self.assertFalse(report['checks']['website_health'])
            self.assertFalse(report['passed'])
            self.assertNotIn('sensitive', output.getvalue())

    def test_real_http_frames_gate_protected_capture(self):
        frames = (
            (b'Content-Length: 5\r\n', b'hello', True),
            (b'Content-Length: 5\r\n', b'', False),
            (b'Content-Length: 5\r\n', b'hell', False),
            (b'Content-Length: 0\r\n', b'', True),
            (b'Content-Length: 65536\r\n', b'x' * 65536, True),
            (b'Content-Length: 65537\r\n', b'x' * 65537, False),
            (b'Content-Length: invalid\r\n', b'', False),
            (b'Content-Length: 0\r\nContent-Length: 0\r\n', b'', False),
            (b'Transfer-Encoding: chunked\r\n', b'5\r\nhello\r\n0\r\n\r\n', True),
            (b'Transfer-Encoding: chunked\r\n', b'5\r\nhell', False),
            (b'Transfer-Encoding: chunked\r\n', b'5\r\nhello\r\n', False),
            (b'', b'complete until EOF', True),
            (b'', b'x' * 65537, False),
        )
        for index, (headers, body, expected) in enumerate(frames):
            with self.subTest(index=index), tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
                root = Path(directory)
                capture, cloud, opener, original, validation, output = self.setup_capture(root, stack)
                opener.return_value = SimpleNamespace(open=lambda *a, **k: http_response(headers=headers, body=body))
                self.assertEqual(capture(root / 'capture'), 0 if expected else 1)
                report = json.loads((root / 'capture/report.json').read_bytes())
                self.assertEqual(report['checks']['website_health'], expected)
                self.assertEqual(report['passed'], expected)
                self.assertEqual((root / 'capture/report.json').stat().st_mode & 0o777, 0o600)
                self.assertNotIn('hello', output.getvalue())

    def test_malformed_cloud_arrays_fail_closed_with_protected_report(self):
        inspect = preflight.inspect_cloud
        for field in ('addresses', 'features'):
            for bad in ({str(preflight.ANY_IPV4): True}, 'not_backups', None, [None], ['backups', 3]):
                with self.subTest(field=field, bad=bad), tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
                    root = Path(directory)
                    capture, cloud, opener, original, validation, output = self.setup_capture(root, stack)
                    droplet = {'id': 12345, 'status': 'active', 'tags': [], 'features': ['backups']}
                    inbound = rule()
                    if field == 'addresses': inbound['sources'][field] = bad
                    else: droplet[field] = bad
                    fake = SimpleNamespace(get=lambda path: {'policy': {'droplet_id': 12345, 'backup_enabled': True,
                        'backup_policy': {'plan': 'weekly', 'weekday': 'SUN', 'hour': 0}}} if path.endswith('/policy') else {'droplet': droplet},
                        firewalls=lambda: [{'id': 'fixture', 'tags': None, 'droplet_ids': [12345], 'inbound_rules': [inbound], 'status': 'succeeded', 'pending_changes': []}])
                    cloud.side_effect = lambda *a: inspect(fake, '12345', 'fixture')
                    self.assertEqual(capture(root / 'capture'), 1)
                    report = root / 'capture/report.json'
                    self.assertFalse(json.loads(report.read_bytes())['passed'])
                    self.assertEqual(report.stat().st_mode & 0o777, 0o600)
        self.assertFalse(preflight.covers_udp({'protocol': 'udp', 'ports': '51820', 'sources': {}}))
        self.assertTrue(preflight.covers_udp(rule(addresses=[str(ipaddress.IPv4Network((value, 1))) for value in (0, 1 << 31)])))
