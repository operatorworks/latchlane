"""Offline behavior controls; privileged guest gates remain separate."""

import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from support import (
    http_response,
    HOST,
    POLICY,
    host_fixture,
    isolated_main,
    load,
    match,
    policy,
    preflight,
    probe,
    terraform_tool,
    terraform_values,
)
from types import SimpleNamespace
from unittest.mock import patch


class ArtifactsPublication(unittest.TestCase):

    def test_effective_record_shared_by_local_consumers(self):
        public = json.loads((HOST.parent / 'testdata/input-cases.json').read_bytes())
        complete = {**public['parity_no_alerts'], **public['parity_existing']}
        prepare, actions = load('prepare-install'), load('inspect-actions')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original, validation, artifact, report = [root / name for name in ('inputs', 'validation', 'plan', 'report')]
            omitted = {key: value for key, value in complete.items() if key != 'overlay_cidr'}
            original.write_text(json.dumps(omitted))
            def record(effective):
                validation.write_text(json.dumps({'inputs_sha256': hashlib.sha256(original.read_bytes()).hexdigest(), 'effective_inputs': effective}))
                validation.chmod(0o600)
            record(complete)
            plan = {'complete': True, 'format_version': '1.2', 'planned_values': terraform_values(), 'variables': {key: {'value': value} for key, value in complete.items()}}
            argv = ['inspect', '--engine', 'terraform', '--target', 'existing', '--recorded-target', 'existing', '--inputs', str(original), '--validation', str(validation), str(artifact)]
            for mismatch in (False, True):
                plan['variables']['overlay_cidr']['value'] = '10.77.0.0/24' if mismatch else complete['overlay_cidr']
                artifact.write_text(json.dumps(plan))
                with patch.object(actions.sys, 'argv', argv), patch.object(actions.sys, 'stdout', io.StringIO()):
                    self.assertEqual(isolated_main(actions), 1 if mismatch else 0)
            # Local preflight uses exactly the decoder's omitted-overlay default.
            host = host_fixture()
            host.update(machine_hash='fixture', owner_identity={'uid': 1002, 'user': 'fixture-owner'},
                        owner_nonroot_key_login=True, recovery_key_login=True, ssh_context={'user': 'fixture-owner'})
            argv = ['preflight', '--hub-ssh', 'fixture', '--droplet-id', '12345', '--firewall-id', 'fixture', '--inputs', str(original), '--validation', str(validation), '--evidence-dir', str(root / 'evidence'), '--website-url', 'https://one.example.invalid/', '--website-url', 'https://two.example.invalid/']
            with patch.object(preflight.urllib.request, 'build_opener', return_value=SimpleNamespace(open=lambda *a, **k: http_response())), patch.object(preflight.sys, 'argv', argv), patch.object(preflight.sys, 'stdout', io.StringIO()), patch.dict(os.environ, {'DIGITALOCEAN_TOKEN': 'synthetic-test-token'}), patch.object(preflight, 'inspect_cloud', return_value=({}, {})), patch.object(preflight, 'host_probe', return_value=host):
                isolated_main(preflight)
            saved = json.loads((root / 'evidence/report.json').read_bytes())
            self.assertNotIn('blocked_stage', saved)
            self.assertEqual(saved['policy_sha256'], hashlib.sha256(json.dumps({'overlay_cidr': complete['overlay_cidr'], 'ssh_public_key': complete['ssh_public_key']}, sort_keys=True, separators=(',', ':')).encode()).hexdigest())
            report = root / 'evidence/report.json'
            argv = ['prepare', '--inputs', str(original), '--validation', str(validation), '--report', str(report), '--output', str(root / 'request')]
            with patch.object(prepare.sys, 'argv', argv), patch.object(prepare.sys, 'stdout', io.StringIO()):
                self.assertEqual(isolated_main(prepare), 0)
                request = json.loads((root / 'request').read_bytes())
                self.assertEqual(request['overlay_cidr'], complete['overlay_cidr'])
                self.assertEqual(request['approved_inputs_sha256'], hashlib.sha256(original.read_bytes()).hexdigest())
                original.write_bytes(original.read_bytes() + b'\n')
                self.assertEqual(isolated_main(prepare), 1)
            # Omitted target=new retains original input/artifact/stack bindings.
            complete = public['parity_no_alerts']
            original.write_text(json.dumps({key: value for key, value in complete.items() if key != 'target'}))
            record(complete)
            urn = 'urn:pulumi:fixture::fixture::pulumi:pulumi:Stack::fixture'
            artifact.write_text(json.dumps({'changeSummary': {'same': 1}, 'steps': [{'op': 'same', 'urn': urn, 'newState': {'type': 'pulumi:pulumi:Stack'}}]}))
            binding = root / 'binding'
            binding.write_text(json.dumps({'target': 'new', 'stack_urn': urn, 'inputs_sha256': hashlib.sha256(original.read_bytes()).hexdigest(), 'artifact_sha256': hashlib.sha256(artifact.read_bytes()).hexdigest()}))
            argv = ['inspect', '--engine', 'pulumi', '--target', 'new', '--recorded-target', 'new', '--inputs', str(original), '--validation', str(validation), '--approval-record', str(binding), str(artifact)]
            with patch.object(actions.sys, 'argv', argv), patch.object(actions.sys, 'stdout', io.StringIO()):
                self.assertEqual(isolated_main(actions), 0)
                original.write_bytes(original.read_bytes() + b'\n')
                self.assertEqual(isolated_main(actions), 1)


class ArtifactsTests(unittest.TestCase):
    def test_inner_planned_hub_paths_native_and_legacy(self):
        host = host_fixture()
        host['addresses']['stdout'] = '[{"ifname":"eth0","addr_info":[{"family":"inet","local":"192.0.2.1"}]}]'
        for hook, field, address, safe in (('input', 'daddr', '10.77.0.1', False),
                ('output', 'saddr', '10.77.0.1', False), ('input', 'daddr', '198.51.100.1', True),
                ('output', 'saddr', '198.51.100.1', True)):
            expressions = [match({'payload': {'protocol': 'ip', 'field': field}}, address), {'drop': None}]
            host['nft']['stdout'] = json.dumps({'nftables': policy(hook, expressions)})
            self.assertEqual(probe.assess(host, POLICY['overlay_cidr'], '12345')['foreign_policy'], safe)
            host['nft']['stdout'] = '{"nftables":[]}'
            option = '-d' if field == 'daddr' else '-s'
            host['before']['tables'] = host['after']['tables'] = 'filter\n'
            host['legacy'] = {'tables': {'ok': True, 'stdout': '*filter\n:' + hook.upper() + ' ACCEPT [0:0]\n-A ' + hook.upper() + ' ' + option + ' ' + address + ' -j DROP\nCOMMIT\n'}}
            self.assertEqual(probe.assess(host, POLICY['overlay_cidr'], '12345')['foreign_policy'], safe)
            host['legacy'] = {}
            host['before']['tables'] = host['after']['tables'] = ''

    def test_real_complete_and_targeted_data_plans(self):
        terraform = terraform_tool()
        if not terraform: self.skipTest('pinned Terraform unavailable')
        actions = load('inspect-actions')
        env = {key: value for key, value in os.environ.items()
               if not key.startswith(('TF_', 'DIGITALOCEAN_', 'SPACES_'))}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            # Synthetic local read-only state supplies a built-in data source;
            # no providers, resources, state operations or cloud calls.
            (root / 'fixture.tfstate').write_text(json.dumps({'version': 4, 'terraform_version': '1.17.3',
                'serial': 1, 'lineage': 'fixture', 'outputs': {'value': {'value': 'fixture', 'type': 'string'}}, 'resources': []}))
            (root / 'main.tf').write_text('''terraform { required_version = "= 1.17.3" }
variable "target" { default = "existing" }
data "terraform_remote_state" "lookup" {
 backend = "local"
 config = { path = "fixture.tfstate" }
}
data "terraform_remote_state" "unrelated" {
 backend = "local"
 config = { path = "fixture.tfstate" }
}
output "dependent" { value = data.terraform_remote_state.lookup.outputs.value }
output "unrelated" { value = data.terraform_remote_state.unrelated.outputs.value }
''')
            def call(*args):
                result = subprocess.run([terraform, '-chdir=' + directory, *args], env=env, capture_output=True, timeout=20)
                self.assertEqual(result.returncode, 0, 'provider-free Terraform fixture failed')
                return result.stdout
            call('init', '-backend=false', '-input=false', '-no-color')
            for targeted in (False, True):
                args = ['plan', '-input=false', '-lock=false', '-no-color', '-out=fixture.plan']
                if targeted: args += ['-target=data.terraform_remote_state.unrelated']
                call(*args)
                plan = json.loads(call('show', '-json', 'fixture.plan'))
                self.assertIs(plan['complete'], not targeted)
                if targeted:
                    self.assertNotIn('dependent', plan['planned_values']['outputs'])
                    with self.assertRaisesRegex(actions.Unsafe, 'incomplete'): actions.inspect(plan, 'terraform', 'existing', 'existing')
                else:
                    self.assertEqual(plan['planned_values']['outputs']['dependent']['value'], 'fixture')
                    self.assertTrue(any(item['address'] == 'data.terraform_remote_state.lookup' for item in plan['prior_state']['values']['root_module']['resources']))
                    self.assertTrue(actions.inspect(plan, 'terraform', 'existing', 'existing')['safe_actions'])
                    for incomplete in (None, False, 1, 'true'):
                        altered = {**plan, 'complete': incomplete}
                        if incomplete is None: altered.pop('complete')
                        with self.assertRaisesRegex(actions.Unsafe, 'incomplete'): actions.inspect(altered, 'terraform', 'existing', 'existing')

    def test_pulumi_hidden_inventory_and_capture_binding(self):
        actions = load("inspect-actions")
        urn = "urn:pulumi:fixture::fixture::pulumi:pulumi:Stack::fixture"
        value = {"changeSummary": {"same": 5}, "steps": [{"op": "same", "urn": urn, "newState": {"type": "pulumi:pulumi:Stack"}}]}
        with self.assertRaisesRegex(actions.Unsafe, "incomplete"):
            actions.inspect(value, "pulumi", "existing", "existing")
        value["changeSummary"]["same"] = 1
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            artifact, inputs, record = (root / name for name in ("preview", "inputs", "record"))
            artifact.write_text(json.dumps(value))
            public = json.loads((HOST.parent / "testdata/input-cases.json").read_text())
            inputs.write_text(json.dumps({**public["parity_no_alerts"], **public["parity_existing"]}))
            validation = root / "validation"
            validation.write_text(json.dumps({"inputs_sha256": hashlib.sha256(inputs.read_bytes()).hexdigest(), "effective_inputs": json.loads(inputs.read_bytes())}))
            validation.chmod(0o600)
            binding = {"target": "existing", "stack_urn": urn, "inputs_sha256": hashlib.sha256(inputs.read_bytes()).hexdigest(), "artifact_sha256": hashlib.sha256(artifact.read_bytes()).hexdigest()}
            argv = ["inspect", "--engine", "pulumi", "--target", "existing", "--recorded-target", "existing", "--inputs", str(inputs), "--validation", str(validation), "--approval-record", str(record), str(artifact)]
            for correct in (True, False):
                record.write_text(json.dumps(binding if correct else {**binding, "inputs_sha256": "0" * 64}))
                with patch.object(actions.sys, "argv", argv), patch.object(actions.sys, "stdout", io.StringIO()):
                    self.assertEqual(isolated_main(actions), 0 if correct else 1)

    def test_synthetic_plans_and_previews(self):
        actions = load("inspect-actions")
        for engine, value in (("terraform", {"complete": True, "format_version": "1.2", "variables": {"target": {"value": "existing"}}, "planned_values": terraform_values(), "resource_changes": []}),
                              ("pulumi", {"changeSummary": {"same": 1}, "steps": [{"op": "same", "urn": "urn:pulumi:fixture::fixture::pulumi:pulumi:Stack::fixture", "type": "pulumi:pulumi:Stack"}]})):
            self.assertTrue(actions.inspect(value, engine, "existing", "existing")["safe_actions"])
            with self.assertRaises(actions.Unsafe):
                actions.inspect(value, engine, "existing", "new")
        for action in (["delete"], ["delete", "create"], ["update"], ["create"]):
            value = {"complete": True, "format_version": "1.2", "variables": {"target": {"value": "existing"}}, "planned_values": terraform_values(), "resource_changes": [{"mode": "managed", "change": {"actions": action}}]}
            with self.assertRaises(actions.Unsafe):
                actions.inspect(value, "terraform", "existing", "existing")
        for op in ("delete", "replace", "create-replacement", "create", "update"):
            with self.assertRaises(actions.Unsafe):
                actions.inspect({"steps": [{"op": op, "type": "digitalocean:index/droplet:Droplet"}]}, "pulumi", "existing", "existing")
        for engine in ("terraform", "pulumi"):
            with self.assertRaises(actions.Unsafe):
                actions.inspect({}, engine, "existing", "existing")

    def test_fifo_and_oversize_consumers_fail_without_waiting(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fifo, original, record, artifact = [root / x for x in ('fifo', 'inputs', 'validation', 'artifact')]
            os.mkfifo(fifo, 0o600)
            cases = json.loads((HOST.parent / 'testdata/input-cases.json').read_bytes())
            value = {**cases['parity_no_alerts'], **cases['parity_existing']}
            raw = json.dumps(value).encode()
            original.write_bytes(raw)
            record.write_text(json.dumps({'inputs_sha256': hashlib.sha256(raw).hexdigest(), 'effective_inputs': value}))
            record.chmod(0o600)
            artifact.write_text('{}')
            commands = [
                ['preflight.py', '--hub-ssh', 'fixture', '--droplet-id', '12345', '--firewall-id', 'fixture', '--inputs', str(fifo), '--validation', str(record), '--evidence-dir', str(root / 'evidence')],
                ['prepare-install.py', '--inputs', str(fifo), '--validation', str(record), '--report', str(artifact), '--output', str(root / 'request')],
                ['inspect-actions.py', '--engine', 'pulumi', '--target', 'existing', '--recorded-target', 'existing', '--inputs', str(fifo), '--validation', str(record), str(artifact)]]
            for argv in commands:
                for candidate in ('fifo', 'oversize'):
                    if candidate == 'oversize':
                        original.write_bytes(raw + b' ' * 65536)  # Otherwise valid JSON.
                        argv = [str(original) if x == str(fifo) else x for x in argv]
                    result = subprocess.run([sys.executable, '-IB', str(HOST / argv[0]), *argv[1:]], capture_output=True, timeout=3)
                    self.assertEqual(result.returncode, 1)
                    self.assertNotIn(b'Traceback', result.stderr)
            helper = load('input-validation')
            original.write_bytes(raw)
            self.assertEqual(helper.effective(helper.read_regular(original), record), value)
            for argv in commands:
                bound = [str(original) if x == str(fifo) else str(fifo) if x == str(record) else x for x in argv]
                result = subprocess.run([sys.executable, '-IB', str(HOST / bound[0]), *bound[1:]], capture_output=True, timeout=3)
                self.assertEqual(result.returncode, 1)
                self.assertNotIn(b'Traceback', result.stderr)
            for argv in commands[1:]:
                bound = [str(original) if x == str(fifo) else str(fifo) if x == str(artifact) else x for x in argv]
                result = subprocess.run([sys.executable, '-IB', str(HOST / bound[0]), *bound[1:]], capture_output=True, timeout=3)
                self.assertEqual(result.returncode, 1)
                self.assertNotIn(b'Traceback', result.stderr)
            record.unlink()
            record.symlink_to(original)
            with self.assertRaises(ValueError): helper.effective(raw, record)

    def test_malformed_preview_objects_are_sanitized(self):
        actions = load('inspect-actions')
        for step in (None, [], 'unknown', {'op': 'read', 'newState': None}, {'op': 'read', 'oldState': []}):
            with self.assertRaises(actions.Unsafe):
                actions.inspect({'steps': [step], 'changeSummary': {'read': 1}}, 'pulumi', 'existing', 'existing')

    def test_bound_malformed_preview_returns_blocked_json(self):
        actions = load('inspect-actions')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inputs, validation, preview, binding = [root / name for name in ('inputs', 'validation', 'preview', 'binding')]
            cases = json.loads((HOST.parent / 'testdata/input-cases.json').read_bytes())
            value = {**cases['parity_no_alerts'], **cases['parity_existing']}
            inputs.write_text(json.dumps(value))
            digest = hashlib.sha256(inputs.read_bytes()).hexdigest()
            validation.write_text(json.dumps({'inputs_sha256': digest, 'effective_inputs': value}))
            validation.chmod(0o600)
            urn = 'urn:pulumi:fixture::fixture::pulumi:pulumi:Stack::fixture'
            preview.write_text(json.dumps({'steps': [{'op': 'same', 'urn': urn, 'newState': {'type': 'pulumi:pulumi:Stack'}}, {'op': 'read', 'urn': urn + '-read', 'newState': None, 'oldState': None}], 'changeSummary': {'same': 1, 'read': 1}}))
            binding.write_text(json.dumps({'inputs_sha256': digest, 'artifact_sha256': hashlib.sha256(preview.read_bytes()).hexdigest(), 'target': 'existing', 'stack_urn': urn}))
            argv = ['inspect', '--engine', 'pulumi', '--target', 'existing', '--recorded-target', 'existing', '--inputs', str(inputs), '--validation', str(validation), '--approval-record', str(binding), str(preview)]
            with patch.object(actions.sys, 'argv', argv), patch.object(actions.sys, 'stdout', io.StringIO()) as out:
                self.assertEqual(isolated_main(actions), 1)
                self.assertEqual(json.loads(out.getvalue()), {'safe_actions': False, 'error': 'inspection_blocked'})

    def test_pinned_assets_and_ci_real_plan_toolchain(self):
        self.assertEqual(probe.reviewed_asset_hash(probe.WG_DROPIN), hashlib.sha256((HOST / 'wg0-policy.conf').read_bytes()).hexdigest())
        self.assertEqual(probe.reviewed_asset_hash(probe.POLICY_UNIT), hashlib.sha256((HOST / 'latchlane-nft.service').read_bytes()).hexdigest())
        self.assertEqual(probe.reviewed_asset_hash("/usr/local/sbin/latchlane-policy"), hashlib.sha256((HOST / 'latchlane-policy').read_bytes()).hexdigest())
        workflow = (HOST.parents[2] / '.github/workflows/ci.yml').read_text().split('  terraform-parity:', 1)[0]
        self.assertLess(workflow.index('hashicorp/setup-terraform@b9cd54a3c349d3f38e8881555d616ced269862dd'), workflow.index('python3 -m unittest'))
        self.assertIn("terraform_version: '1.17.3'", workflow)
        self.assertIn('terraform_wrapper: false', workflow)

    def test_output_inventory_shapes_and_actions(self):
        inspect = load('inspect-actions')
        plan = {'format_version': '1.2', 'complete': True, 'variables': {'target': {'value': 'existing'}},
                'planned_values': {'root_module': {}}}
        for actions in (['create'], ['update'], ['no-op']):
            plan['output_changes'] = {'fixture': {'actions': actions}}
            self.assertTrue(inspect.inspect(plan, 'terraform', 'existing', 'existing')['safe_actions'])
        for outputs in (None, [], {'fixture': None}, {'fixture': {}}, {'fixture': {'actions': 'create'}},
                *({'fixture': {'actions': actions}} for actions in
                  ([], ['read'], ['delete'], ['create', 'delete'], ['delete', 'create'], ['unknown'], ['create', 'update']))):
            plan['output_changes'] = outputs
            with self.assertRaises(inspect.Unsafe): inspect.inspect(plan, 'terraform', 'existing', 'existing')

    def test_actual_local_five_output_destroy_and_normal_plan(self):
        if not terraform_tool(): self.skipTest('pinned Terraform unavailable; CI installs it before discovery')
        inspect = load('inspect-actions')
        env = {k: v for k, v in os.environ.items() if not k.startswith(('TF_', 'DIGITALOCEAN_', 'SPACES_'))}
        values = {k: v['value'] for k, v in terraform_values()['outputs'].items()}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'terraform.tfstate').write_text(json.dumps({'version': 4, 'terraform_version': '1.17.3',
                'serial': 1, 'lineage': 'fixture', 'resources': [],
                'outputs': {k: {'value': v, 'type': 'string'} for k, v in values.items()}}))
            (root / 'main.tf').write_text('terraform { required_version = "= 1.17.3" }\n'
                'variable "target" { default = "existing" }\n' + ''.join(
                    'output "' + k + '" { value = ' + json.dumps(v) + ' }\n' for k, v in values.items()))
            def call(*args):
                result = subprocess.run([terraform_tool(), '-chdir=' + directory, *args], env=env,
                                        capture_output=True, timeout=20)
                self.assertEqual(result.returncode, 0, 'local provider-free plan failed')
                return result.stdout
            call('init', '-backend=false', '-input=false', '-no-color')
            for destroy in (False, True):
                call('plan', '-input=false', '-lock=false', '-no-color', '-out=fixture.plan',
                     *(['-destroy'] if destroy else []))
                plan = json.loads(call('show', '-json', 'fixture.plan'))
                self.assertIs(plan['complete'], True)
                self.assertEqual(plan['planned_values']['root_module'], {})
                self.assertEqual(plan.get('resource_changes', []), [])
                self.assertEqual(set(plan['output_changes']), set(values))
                self.assertEqual({tuple(v['actions']) for v in plan['output_changes'].values()},
                                 {('delete',)} if destroy else {('no-op',)})
                if destroy:
                    with self.assertRaises(inspect.Unsafe): inspect.inspect(plan, 'terraform', 'existing', 'existing')
                else: self.assertTrue(inspect.inspect(plan, 'terraform', 'existing', 'existing')['safe_actions'])


class StandaloneTools(unittest.TestCase):
    def test_isolated_absolute_scripts_load_from_any_working_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            for name in ('inspect-actions', 'prepare-install', 'preflight'):
                result = subprocess.run([sys.executable, '-IB', str(HOST / (name + '.py')), '--help'],
                                        cwd=directory, capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 0)
