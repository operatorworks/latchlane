"""Offline behavior controls; privileged guest gates remain separate."""

import base64
import copy
import fcntl
import errno
import io
import json
import os
import signal
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack, nullcontext
from pathlib import Path
from support import (
    HOST,
    POLICY,
    activation_model,
    admin,
    fixture,
    installer,
    original_rollout_lock,
    probe,
)
from types import SimpleNamespace
from unittest.mock import patch


class LiveOwnership(unittest.TestCase):
    identity = {'interface': 'wg0', 'ifindex': 41, 'kind': 'wireguard', 'port': 51820, 'boot_id': 'fixture-boot'}

    def test_live_identity_reads_only_index_type_port_and_boot(self):
        link = {'ifname': 'wg0', 'ifindex': 41, 'linkinfo': {'info_kind': 'wireguard'}}
        with patch.object(admin, 'run', side_effect=[SimpleNamespace(stdout=json.dumps([link]).encode()), SimpleNamespace(stdout=b'51820\n')]), patch.object(admin.Path, 'read_text', return_value='fixture-boot\n'):
            self.assertEqual(admin.live_identity(), self.identity)
        for change in ({'ifindex': 42, 'linkinfo': {'info_kind': 'dummy'}}, {'ifindex': True}):
            with patch.object(admin, 'run', return_value=SimpleNamespace(stdout=json.dumps([{**link, **change}]).encode())):
                with self.assertRaises(admin.Rejected): admin.live_identity()

    def test_success_absent_and_failed_start_cleanup(self):
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            exists = [True]
            stack.enter_context(patch.object(admin, 'SCRATCH', directory))
            stack.enter_context(patch.object(admin, 'secure'))
            stack.enter_context(patch.object(admin, 'present', side_effect=lambda: exists[0]))
            stack.enter_context(patch.object(admin, 'live_identity', return_value=self.identity))
            marker = Path(directory) / 'activation-owned.json'
            marker.write_text(json.dumps(self.identity))
            admin.require_live_owner()
            def delete(argv, **kwargs): exists[0] = False
            with patch.object(admin, 'run', side_effect=delete) as run:
                admin.cleanup_activation()
                self.assertEqual(run.call_count, 1)
            self.assertFalse(marker.exists())
            admin.require_live_owner()  # Configured but stopped needs no live proof.
            admin.cleanup_activation()
            # A wg-quick failure before PostUp creates no receipt; its own trap
            # owns cleanup. Unknown remaining links are never adopted/deleted.
            exists[0] = True
            with patch.object(admin, 'run') as run:
                admin.cleanup_activation()
                run.assert_not_called()
                with self.assertRaises(admin.Rejected): admin.require_live_owner()

    def test_activation_hook_records_created_identity_before_confirmation(self):
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            config, rollout = Path(directory) / 'durable.conf', Path(directory) / 'rollout.json'
            config.write_bytes(fixture(1))
            exists = [False]
            for name, value in (('SCRATCH', directory), ('CONFIG', str(config)), ('ROLLOUT', str(rollout))):
                stack.enter_context(patch.object(admin, name, value))
            stack.enter_context(patch.object(admin, 'secure'))
            stack.enter_context(patch.object(admin, 'rollout_lock', side_effect=nullcontext))
            stack.enter_context(patch.object(admin, 'validate_kernel'))
            stack.enter_context(patch.object(admin, 'forwarding_ready'))
            stack.enter_context(patch.object(admin, 'table_present', return_value=True))
            stack.enter_context(patch.object(admin, 'present', side_effect=lambda: exists[0]))
            stack.enter_context(patch.object(admin, 'live_identity', return_value=self.identity))
            stack.enter_context(patch.object(admin, 'live_peers', return_value=admin.parse(fixture(1), POLICY)[1]))
            def up(argv, **kwargs):
                self.assertEqual(argv[:2], ['/usr/bin/wg-quick', 'up'])
                raw = Path(argv[2]).read_bytes()
                self.assertLess(raw.index(b'PostUp = '), raw.index(b'[Peer]'))
                exists[0] = True
                admin.claim_activation()
            stack.enter_context(patch.object(admin, 'run', side_effect=up))
            desired = admin.parse(fixture(1), POLICY)
            admin.save_rollout('durable', admin.revision(desired))
            admin.activate(POLICY)
            self.assertEqual(json.loads((Path(directory) / 'activation-owned.json').read_bytes()), self.identity)
            self.assertEqual(config.read_bytes(), fixture(1))
            self.assertEqual(json.loads(rollout.read_bytes())['rollout'], 'applied')


class AdminTests(unittest.TestCase):
    def test_policy_live_expected_empty_and_changed(self):
        value = json.loads((installer.HOST / "tests/policy-live.json").read_text())
        self.assertTrue(admin.policy_matches(value, POLICY))
        self.assertFalse(admin.policy_matches({"nftables": value["nftables"][:1]}, POLICY))
        for changed in (copy.deepcopy(value), copy.deepcopy(value)):
            changed["nftables"][-1]["rule"]["expr"][-1] = {"accept": None}
            self.assertFalse(admin.policy_matches(changed, POLICY))
        value["nftables"][-1]["rule"]["expr"].insert(0, {"counter": {"packets": 100, "bytes": 9000}})
        self.assertTrue(admin.policy_matches(value, POLICY))

    def test_sigterm_start_receipt_and_stoppost_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            # Real SIGTERM bypasses Python except/finally handlers after simulated
            # creation. No real interface, unit or namespace is touched.
            script = '''import importlib.util, os, signal
from contextlib import nullcontext
from pathlib import Path
spec=importlib.util.spec_from_file_location("admin", os.environ["MODULE"])
a=importlib.util.module_from_spec(spec); spec.loader.exec_module(a)
a.SCRATCH=os.environ["SCRATCH"]
a.secure=lambda *args, **kwargs: None
a.rollout_lock=nullcontext
a.activation_guard=lambda *args, **kwargs: None
a.read=lambda path: b"fixture"
a.parse=lambda *args: None
a.validate_kernel=lambda *args: None
a.render=lambda *args: b"[Interface]\\n"
a.present=lambda: False
def run(argv, **kwargs):
 Path(a.SCRATCH+"/link").touch()
 Path(a.SCRATCH+"/activation-owned.json").write_text('{"interface":"wg0","ifindex":41,"kind":"wireguard","port":51820,"boot_id":"fixture-boot"}')
 os.kill(os.getpid(), signal.SIGTERM)
a.run=run
a.activate({})
'''
            result = subprocess.run([sys.executable, "-IB", "-c", script], env={"MODULE": str(installer.HOST / "latchlane-admin.py"), "SCRATCH": directory}, capture_output=True, timeout=5)
            self.assertEqual(result.returncode, -signal.SIGTERM)
            link = Path(directory) / "link"
            self.assertTrue(link.exists())
            with patch.object(admin, "live_identity", return_value={"interface": "wg0", "ifindex": 41, "kind": "wireguard", "port": 51820, "boot_id": "fixture-boot"}), patch.object(admin, "SCRATCH", directory), patch.object(admin, "secure"), patch.object(admin, "present", side_effect=link.exists), patch.object(admin, "run", side_effect=lambda *a, **kw: link.unlink()):
                admin.cleanup_activation()
                admin.cleanup_activation()
                self.assertFalse(link.exists())
                link.touch()  # Foreign first install without our start receipt.
                admin.cleanup_activation()
                self.assertTrue(link.exists())

    def test_loader_failure_quiesces_and_stop_preserves_unclaimed_or_live(self):
        source = (installer.HOST / "latchlane-policy").read_text()
        start = source.index('claim() {')
        end = source.index('\ncase "${1-}"', start)
        # Replace only external commands/paths, preserving actual control flow.
        script = source[:start] + 'claim() { test "$CLAIM" = yes; }\n' + source[end:]
        script = script.replace('/usr/bin/systemctl', 'systemctl').replace('/usr/sbin/nft', 'nft').replace('/sys/class/net/wg0', '"$LINK"')
        stub = '''systemctl() { printf 'STOP\\n'; test "$SURVIVE" = yes || rm -f "$LINK"; }
nft() { case "$1" in -c) test "$VALID" = yes ;; delete) printf 'DELETE\\n';; *) return 0 ;; esac; }
'''
        for operation, claim, valid, survive, deleted in (("load", "no", "yes", "no", False), ("load", "yes", "no", "no", False), ("stop", "no", "yes", "no", False), ("stop", "yes", "yes", "yes", False), ("stop", "yes", "yes", "no", True)):
            with tempfile.TemporaryDirectory() as directory:
                link = Path(directory) / "link"
                link.touch()
                result = subprocess.run(["/bin/sh", "-eu", "-c", stub + script, "fixture", operation], env={"CLAIM": claim, "VALID": valid, "SURVIVE": survive, "LINK": str(link)}, capture_output=True, timeout=3)
                self.assertIn(b"STOP", result.stdout)
                self.assertEqual(b"DELETE" in result.stdout, deleted)
                self.assertEqual(link.exists(), survive == "yes")

    def test_actual_table_guard_rejects_empty_changed_or_wrong_claim(self):
        value = json.loads((installer.HOST / "tests/policy-live.json").read_text())
        source = (installer.HOST / "latchlane.nft.tmpl").read_bytes().replace(b"@OVERLAY_CIDR@", b"10.77.0.0/24").replace(b"@OVERLAY_HUB@", b"10.77.0.1")
        for variant, expected in ((value, True), ({"nftables": value["nftables"][:1]}, False), ({"nftables": value["nftables"][:-1]}, False)):
            def read(path):
                return source if path.endswith(".nft") else json.dumps(POLICY).encode()
            with patch.object(admin, "secure"), patch.object(admin, "read", side_effect=read), patch.object(admin, "run", return_value=subprocess.CompletedProcess([], 0, json.dumps(variant).encode())):
                self.assertEqual(admin.table_present(), expected)

    def test_removal_stop_fault_leaves_unconfirmed_old_config(self):
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            config, rollout = activation_model(stack, directory, 2)
            admin.save_rollout("applied", admin.revision(admin.parse(fixture(2), POLICY)))
            stack.enter_context(patch.object(admin.sys, "stdin", SimpleNamespace(buffer=io.BytesIO(fixture(1)))))
            stack.enter_context(patch.object(admin, "require_live_owner"))
            stack.enter_context(patch.object(admin, "present", return_value=True))
            stack.enter_context(patch.object(admin, "live_peers", return_value=admin.parse(fixture(2), POLICY)[1]))
            run = stack.enter_context(patch.object(admin, "run", side_effect=admin.Rejected("command_failed")))
            with self.assertRaises(admin.Rejected):
                admin.execute("install", POLICY, admin.sys.stdin.buffer.getvalue())
            self.assertTrue(config.read_bytes() == fixture(2), "private fixture changed before publication")
            run.side_effect = None
            run.return_value = subprocess.CompletedProcess([], 0, b"active\n")
            with patch.object(admin, "forwarding_ready"):
                self.assertEqual(admin.status(POLICY)["rollout"], "intended_revision_unconfirmed")
            with self.assertRaisesRegex(admin.Rejected, "intended_revision_unconfirmed"):
                admin.confirmed_revision(admin.parse(config.read_bytes(), POLICY), quiesce=False)

    def test_render_roundtrip(self):
        for count in (0, 1, 2, 10):
            raw = fixture(count)
            parsed = admin.parse(raw, POLICY)
            self.assertEqual(len(parsed[1]), count)
            self.assertEqual(admin.render(parsed), raw)
            self.assertNotIn(b"Address", admin.render(parsed, native=True))

    def test_rejections(self):
        raw = fixture()
        candidates = [raw + b"\n[Interface]\n", raw + b"\n[Other]\n", raw + b"# PostUp = forbidden\n",
                      raw + b"PostUp = forbidden\n", raw + b"Endpoint = forbidden\n", raw + b"DNS = forbidden\n",
                      raw + b"SaveConfig = true\n", raw + b"Table = auto\n", raw + b"MTU = 1420\n",
                      raw + b"\x00", raw.replace(b"\n", b"\r\n"), b"x" * 65537,
                      raw.replace(b"10.77.0.2/32", b"10.77.0.1/32"), raw.replace(b"10.77.0.2/32", b"10.77.0.0/32"),
                      raw.replace(b"10.77.0.2/32", b"10.77.0.255/32"), raw.replace(b"10.77.0.2/32", b"10.77.0.3/32"),
                      raw.replace(b"10.77.0.2/32", b"10.77.0.2/32, 192.0.2.1/32"),
                      raw.replace(b"10.77.0.2/32", b"10.77.0.0/24"), raw.replace(b"ListenPort = 51820", b"ListenPort = 51821"),
                      raw.replace(b"ListenPort = 51820", b"ListenPort = 51820\nListenPort = 51820"),
                      raw.replace(b"Address = 10.77.0.1/24", b"Address = 10.77.0.1/32")]
        parsed = admin.parse(raw, POLICY)
        candidates += [raw.replace(parsed[1][1][0].encode(), parsed[1][0][0].encode())]
        for candidate in candidates:
            with self.assertRaises(admin.Rejected):
                admin.parse(candidate, POLICY)

    def test_exact_verbs(self):
        sudo = (HOST / "sudoers-latchlane-admin").read_text()
        lines = sudo.splitlines()[1:]
        self.assertEqual(len(admin.VERBS), 10)
        self.assertEqual(probe.ADMIN_VERBS, set(admin.VERBS))
        self.assertEqual(lines, ['latchlane-admin ALL=(root) NOPASSWD: NOSETENV: /usr/local/sbin/latchlane-admin ' + verb for verb in admin.VERBS])
        self.assertEqual(len(lines), len(admin.VERBS))
        self.assertEqual({line.split()[-1] for line in lines}, set(admin.VERBS))
        self.assertNotIn("*", sudo)
        self.assertNotIn("NOPASSWD:ALL", sudo)
        self.assertIn("/usr/bin/python3 -I", (HOST / "latchlane-admin").read_text())

    def test_native_isolation_cleanup(self):
        parsed = admin.parse(fixture(), POLICY)
        with tempfile.TemporaryDirectory() as directory:
            calls = []
            def fail(argv, *args, **kwargs):
                calls.append(argv)
                if "setconf" in argv:
                    raise admin.Rejected("command_failed")
            with patch.object(admin, "SCRATCH", directory), patch.object(admin, "public_key", return_value=base64.b64encode(b"x"*32).decode()), patch.object(admin, "run", side_effect=fail):
                with self.assertRaises(admin.Rejected):
                    admin.validate_kernel(parsed)
            self.assertIn("delete", calls[-1])
            self.assertEqual(os.listdir(directory), [])

    def test_hub_peer_duplicate(self):
        parsed = admin.parse(fixture(), POLICY)
        with patch.object(admin, "public_key", return_value=parsed[1][0][0]):
            with self.assertRaisesRegex(admin.Rejected, "duplicate_hub_identity"):
                admin.validate_kernel(parsed)

    def test_candidate_creation_failure_restores_only_confirmed_nonremoval_receipt(self):
        for case in ('durable', 'applied', 'removal', 'unconfirmed', 'missing', 'bad-digest', 'changed-old'):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
                root = Path(directory)
                config_dir, state_dir = root / 'config', root / 'state'
                config_dir.mkdir(mode=0o700)
                state_dir.mkdir(mode=0o700)
                config, rollout = config_dir / 'wg0.conf', state_dir / 'rollout.json'
                previous = fixture(2 if case == 'removal' else 1)
                config.write_bytes(previous)
                config.chmod(0o600)
                for name, value in (('CONFIG', str(config)), ('ROLLOUT', str(rollout))):
                    stack.enter_context(patch.object(admin, name, value))
                stack.enter_context(patch.object(admin, 'secure'))
                stack.enter_context(patch.object(admin, 'rollout_lock', side_effect=nullcontext))
                stack.enter_context(patch.object(admin, 'validate_kernel'))
                stack.enter_context(patch.object(admin, 'quiesce_revocation'))
                stack.enter_context(patch.object(admin, 'forwarding_ready'))
                stack.enter_context(patch.object(admin, 'present', return_value=False))
                stack.enter_context(patch.object(admin, 'table_present', return_value=True))
                stack.enter_context(patch.object(admin, 'run', return_value=SimpleNamespace(stdout=b'inactive\n')))
                sync = stack.enter_context(patch.object(admin, 'sync', side_effect=AssertionError('failed candidate reached sync')))
                if case != 'missing':
                    digest = '0' * 64 if case == 'bad-digest' else admin.revision(admin.parse(previous, POLICY))
                    admin.save_rollout('replacing' if case == 'unconfirmed' else 'applied' if case == 'applied' else 'durable', digest)
                prior = rollout.read_bytes() if rollout.exists() else None
                real_mkstemp = admin.tempfile.mkstemp
                def create(*args, **kwargs):
                    if kwargs.get('dir') == str(config_dir):
                        if case == 'changed-old': config.write_bytes(fixture(0))
                        raise OSError(errno.ENOSPC, 'synthetic candidate creation failure')
                    return real_mkstemp(*args, **kwargs)
                stack.enter_context(patch.object(admin.tempfile, 'mkstemp', side_effect=create))
                with self.assertRaisesRegex(admin.Rejected, 'rejected_before_replace'):
                    admin.execute('install', POLICY, fixture(1 if case == 'removal' else 2))
                sync.assert_not_called()
                self.assertEqual(config.read_bytes(), fixture(0) if case == 'changed-old' else previous)
                if case in ('durable', 'applied'):
                    self.assertEqual(rollout.read_bytes(), prior)
                    admin.confirmed_revision(admin.parse(previous, POLICY))
                else:
                    self.assertNotEqual(rollout.read_bytes(), prior)
                    self.assertEqual(admin.status(POLICY)['rollout'], 'intended_revision_unconfirmed')
                    for verb in ('start', 'sync'):
                        with self.assertRaisesRegex(admin.Rejected, 'intended_revision_unconfirmed'):
                            admin.execute(verb, POLICY)
                self.assertEqual(list(config_dir.iterdir()), [config])

    def test_fsync_before_and_after_replace(self):
        for failure, expected, content in [(1, "rejected_before_replace", b"old"), (2, "replaced_durability_uncertain", b"desired")]:
            with tempfile.TemporaryDirectory() as directory:
                path = str(Path(directory) / "wg0.conf")
                Path(path).write_bytes(b"old")
                calls = 0
                real_fsync = os.fsync
                def fsync(fd):
                    nonlocal calls
                    calls += 1
                    if calls == failure:
                        raise OSError("synthetic secret-bearing error")
                    real_fsync(fd)
                with patch.object(admin, "secure"), patch.object(admin, "CONFIG", path), patch.object(admin, "run") as run, patch.object(admin.os, "fsync", side_effect=fsync):
                    with self.assertRaisesRegex(admin.Rejected, expected):
                        admin.atomic(path, b"desired")
                    self.assertEqual(Path(path).read_bytes(), content)
                    self.assertEqual(run.called, failure == 2)
                self.assertEqual(os.listdir(directory), ["wg0.conf"])

    def test_sync_failure_stops_without_restoring(self):
        with patch.object(admin, "require_live_owner"), patch.object(admin, "present", return_value=True), patch.object(admin, "table_present", return_value=False), patch.object(admin, "run") as run:
            with self.assertRaisesRegex(admin.Rejected, "rollout_pending"):
                admin.sync(admin.parse(fixture(0), POLICY))
            self.assertEqual(run.call_args.args[0], ["/usr/bin/systemctl", "stop", admin.UNIT])

    def test_symlinks_and_writable_parents_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config"
            path.write_bytes(b"test")
            link = Path(directory) / "link"
            link.symlink_to(path)
            with self.assertRaises(admin.Rejected):
                admin.read(str(link))
            os.chmod(directory, 0o777)
            with self.assertRaises(admin.Rejected):
                admin.read(str(path))

    def test_scoped_assets(self):
        rules = (HOST / "latchlane.nft.tmpl").read_text()
        self.assertNotIn("flush", rules)
        self.assertEqual(rules.count("policy accept;"), 2)
        self.assertNotIn("policy drop", rules)
        for line in rules.splitlines():
            if " drop" in line:
                self.assertIn('"wg0"', line)
        self.assertLess(rules.index("tcp dport 22 drop"), rules.index("ip saddr"))
        self.assertIn('oifname "wg0" drop', rules)
        self.assertNotIn("80", rules)
        self.assertNotIn("443", rules)
        unit = (HOST / "wg0-policy.conf").read_text()
        self.assertIn("BindsTo=latchlane-nft.service", unit)
        self.assertEqual([line for line in unit.splitlines() if line.startswith("ExecReload=")], ["ExecReload="])

    def test_revocation_quiesces_before_replace(self):
        old = admin.parse(fixture(2), POLICY)
        desired = admin.parse(fixture(1), POLICY)
        calls = []
        with patch.object(admin, "require_live_owner"), patch.object(admin, "present", side_effect=[True, False]), patch.object(admin, "live_peers", return_value=old[1]), patch.object(admin, "run", side_effect=lambda argv, **kw: calls.append(argv)):
            admin.quiesce_revocation(desired)
        self.assertEqual(calls, [["/usr/bin/systemctl", "stop", admin.UNIT]])

    def test_interruption_after_replace_preserves_desired(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "wg0.conf")
            Path(path).write_bytes(b"old")
            real_replace = os.replace
            def interrupt(source, target):
                real_replace(source, target)
                raise KeyboardInterrupt()
            with patch.object(admin, "secure"), patch.object(admin.os, "replace", side_effect=interrupt):
                with self.assertRaises(KeyboardInterrupt):
                    admin.atomic(path, b"desired")
            self.assertEqual(Path(path).read_bytes(), b"desired")
            self.assertEqual(os.listdir(directory), ["wg0.conf"])

    def test_unknown_live_membership_stops(self):
        with patch.object(admin, "require_live_owner"), patch.object(admin, "present", return_value=True), patch.object(admin, "live_peers", side_effect=admin.Rejected("unknown")), patch.object(admin, "run") as run:
            with self.assertRaisesRegex(admin.Rejected, "rollout_pending"):
                admin.quiesce_revocation(admin.parse(fixture(0), POLICY))
            run.assert_called_once_with(["/usr/bin/systemctl", "stop", admin.UNIT], check=False)

    def test_lifecycle_observation_of_missing_policy_stops_tunnel(self):
        with patch.object(admin, "read", return_value=fixture(0)), patch.object(admin, "validate_kernel"), patch.object(admin, "confirmed_revision"), patch.object(admin, "rollout_lock", side_effect=nullcontext), patch.object(admin, "table_present", return_value=False), patch.object(admin, "run") as run:
            with self.assertRaisesRegex(admin.Rejected, "policy_missing"):
                admin.execute("start", POLICY)
            run.assert_called_once_with(["/usr/bin/systemctl", "stop", admin.UNIT], check=False)

    def test_surviving_old_config_never_blessed_by_lifecycle_or_boot(self):
        for verb in ("sync", "start", "restart", "boot"):
            with self.subTest(verb=verb), tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
                activation_model(stack, directory, 2)
                admin.save_rollout("replacing", admin.revision(admin.parse(fixture(1), POLICY)))
                run = stack.enter_context(patch.object(admin, "run"))
                with self.assertRaisesRegex(admin.Rejected, "intended_revision_unconfirmed"):
                    if verb == "boot":
                        admin.activation_guard(POLICY)
                    else:
                        admin.execute(verb, POLICY)
                self.assertFalse(any(call.args[0][1] in ("start", "restart") for call in run.call_args_list))

    def test_matching_pending_revision_repersists_then_confirms(self):
        for verb in ("start", "restart", "boot"):
            with self.subTest(verb=verb), tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
                config, rollout = activation_model(stack, directory)
                desired = admin.parse(config.read_bytes(), POLICY)
                admin.save_rollout("replacing", admin.revision(desired))
                stack.enter_context(patch.object(admin, "present", return_value=True))
                stack.enter_context(patch.object(admin, "live_peers", return_value=desired[1]))
                stack.enter_context(patch.object(admin, "run"))
                if verb == "boot":
                    admin.activation_guard(POLICY)
                    self.assertEqual(json.loads(rollout.read_bytes())["rollout"], "rollout_pending")
                    admin.activation_guard(POLICY, confirm=True)
                else:
                    self.assertEqual(admin.execute(verb, POLICY), {"rollout": "applied"})
                self.assertEqual(json.loads(rollout.read_bytes())["rollout"], "applied")

    def test_fresh_install_can_recover_unknown_intent_without_rollback(self):
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            config, rollout = activation_model(stack, directory, 2)
            rollout.write_text('{"rollout":"replacing"}')
            stack.enter_context(patch.object(admin.sys, "stdin", io.TextIOWrapper(io.BytesIO(fixture(1)))))
            stack.enter_context(patch.object(admin, "present", return_value=False))
            self.assertEqual(admin.execute("install", POLICY, fixture(1)), {"rollout": "durable"})
            self.assertEqual(config.read_bytes(), fixture(1))
            self.assertEqual(json.loads(rollout.read_bytes())["intended_sha256"], admin.revision(admin.parse(fixture(1), POLICY)))

    def test_primary_postrename_error_survives_secondary_journal_failure(self):
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            config, rollout = activation_model(stack, directory, 2)
            stack.enter_context(patch.object(admin.sys, "stdin", io.TextIOWrapper(io.BytesIO(fixture(1)))))
            stack.enter_context(patch.object(admin, "present", return_value=False))
            stack.enter_context(patch.object(admin, "run"))
            fsync, calls = os.fsync, []
            def fail(fd):
                calls.append(fd)
                if len(calls) in (4, 5):
                    raise OSError("private diagnostic")
                return fsync(fd)
            stack.enter_context(patch.object(admin.os, "fsync", side_effect=fail))
            with self.assertRaisesRegex(admin.Rejected, "replaced_durability_uncertain"):
                admin.execute("install", POLICY, fixture(1))
            self.assertEqual(config.read_bytes(), fixture(1))
            self.assertEqual(json.loads(rollout.read_bytes())["rollout"], "replacing")

    def test_failed_live_confirmation_stops_and_retains_intent(self):
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            _, rollout = activation_model(stack, directory)
            admin.save_rollout("rollout_pending", admin.revision(admin.parse(fixture(1), POLICY)))
            stack.enter_context(patch.object(admin, "present", return_value=True))
            stack.enter_context(patch.object(admin, "quiesce_revocation"))
            stack.enter_context(patch.object(admin, "live_peers", return_value=[]))
            run = stack.enter_context(patch.object(admin, "run"))
            with self.assertRaisesRegex(admin.Rejected, "rollout_pending"):
                admin.execute("restart", POLICY)
            self.assertTrue(any(call.args[0][1] == "stop" for call in run.call_args_list))
            self.assertEqual(json.loads(rollout.read_bytes())["rollout"], "rollout_pending")

    def test_boot_durability_failure_never_recursively_stops_own_job(self):
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            activation_model(stack, directory)
            admin.save_rollout("replacing", admin.revision(admin.parse(fixture(1), POLICY)))
            run = stack.enter_context(patch.object(admin, "run"))
            real_fsync, calls = os.fsync, []
            def fail(fd):
                calls.append(fd)
                if len(calls) == 4:
                    raise OSError("synthetic")
                return real_fsync(fd)
            stack.enter_context(patch.object(admin.os, "fsync", side_effect=fail))
            with self.assertRaisesRegex(admin.Rejected, "replaced_durability_uncertain"):
                admin.activation_guard(POLICY)
            run.assert_not_called()

    def test_systemd_activation_holds_real_lock_until_live_confirmation(self):
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            _, rollout = activation_model(stack, directory)
            stack.enter_context(patch.object(admin, "SCRATCH", directory))
            # Use the real scoped lock rather than the model's lock stub.
            stack.enter_context(patch.object(admin, "rollout_lock", original_rollout_lock))
            desired = admin.parse(fixture(1), POLICY)
            admin.save_rollout("replacing", admin.revision(desired))
            stack.enter_context(patch.object(admin, "present", side_effect=[False, True]))
            stack.enter_context(patch.object(admin, "live_peers", return_value=desired[1]))
            def run(argv, **kwargs):
                if argv[:2] == ["/usr/bin/wg-quick", "up"]:
                    with open(Path(directory) / "admin.lock", "wb") as other:
                        with self.assertRaises(BlockingIOError):
                            fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return subprocess.CompletedProcess(argv, 0)
            stack.enter_context(patch.object(admin, "run", side_effect=run))
            admin.activate(POLICY)
            self.assertEqual(json.loads(rollout.read_bytes())["rollout"], "applied")
            with open(Path(directory) / "admin.lock", "wb") as other:
                fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_failed_activation_keeps_durable_bytes_and_truthful_state(self):
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            config, rollout = activation_model(stack, directory)
            stack.enter_context(patch.object(admin, 'SCRATCH', directory))
            desired = admin.parse(fixture(1), POLICY)
            admin.save_rollout('durable', admin.revision(desired))
            before = config.read_bytes()
            stack.enter_context(patch.object(admin, 'present', return_value=False))
            stack.enter_context(patch.object(admin, 'run', side_effect=admin.Rejected('command_failed')))
            with self.assertRaises(admin.Rejected): admin.activate(POLICY)
            self.assertEqual(config.read_bytes(), before)
            self.assertEqual(json.loads(rollout.read_bytes())['rollout'], 'rollout_pending')

    def test_actual_policy_decoding_and_sync_quiescence(self):
        parsed = admin.parse(fixture(), POLICY)
        live = (HOST / 'tests/policy-live.json').read_bytes()
        for receipt, nft, healthy in ((json.dumps(POLICY).encode(), live, True),
                (b'{', live, False), (b'[]', live, False), (b'null', live, False),
                (json.dumps(POLICY).encode(), b'{', False),
                (json.dumps(POLICY).encode(), b'[]', False),
                (json.dumps(POLICY).encode(), b'{"nftables":null}', False),
                (json.dumps(POLICY).encode(), b'{"nftables":[{"rule":null}]}', False),
                (json.dumps(POLICY).encode(), b'{"nftables":[{"rule":{"expr":[null]}}]}', False)):
            calls = []
            def run(argv, *args, **kwargs):
                calls.append(argv)
                return SimpleNamespace(returncode=0, stdout=nft if argv[0].endswith('nft') else b'')
            def read(path):
                if path == admin.CONFIG: return fixture()
                if path == admin.ROLLOUT:
                    return json.dumps({'rollout': 'applied', 'intended_sha256': admin.revision(parsed)}).encode()
                return receipt if path.endswith('table-owner.json') else json.dumps(POLICY).encode()
            with (tempfile.TemporaryDirectory() as directory,
                  patch.object(admin, 'SCRATCH', directory),
                  patch.object(admin, 'secure'),
                  patch.object(admin, 'read', side_effect=read),
                  patch.object(admin, 'policy_source_matches', return_value=True),
                  patch.object(admin, 'run', side_effect=run),
                  patch.object(admin, 'require_live_owner'),
                  patch.object(admin, 'present', return_value=True),
                  patch.object(admin, 'live_peers', return_value=parsed[1])):
                if healthy:
                    self.assertEqual(admin.sync(parsed), 'applied')
                else:
                    with self.assertRaisesRegex(admin.Rejected, 'rollout_pending'):
                        admin.sync(parsed)
                self.assertEqual(['/usr/bin/systemctl', 'stop', admin.UNIT] in calls, not healthy)
                if not healthy:
                    self.assertFalse(admin.table_present())
                    self.assertFalse(any('syncconf' in argv for argv in calls))
                    with patch.object(admin.os.path, 'exists', return_value=True):
                        with patch.object(admin, "forwarding_ready"):
                            status = admin.status(POLICY)
                    self.assertFalse(status['table_present'])
                    self.assertEqual(status['rollout'], 'rollout_pending')
        with patch.object(admin, 'require_live_owner', side_effect=admin.Rejected('foreign')), patch.object(admin, 'run') as run:
            with self.assertRaises(admin.Rejected): admin.sync(parsed)
            run.assert_not_called()


class StatusObservation(unittest.TestCase):
    def test_one_table_observation_drives_classification_and_field(self):
        with tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
            config, rollout = activation_model(stack, directory)
            desired = admin.parse(config.read_bytes(), POLICY)
            admin.save_rollout("applied", admin.revision(desired))
            stack.enter_context(patch.object(admin, "present", return_value=True))
            stack.enter_context(patch.object(admin, "live_peers", return_value=desired[1]))
            stack.enter_context(patch.object(admin, "run", return_value=SimpleNamespace(stdout=b"active")))
            observe = stack.enter_context(patch.object(admin, "table_present", side_effect=[True, False]))
            status = admin.status(POLICY)
            self.assertEqual(status["rollout"], "applied")
            self.assertIs(status["table_present"], True)
            observe.assert_called_once_with()

    def test_claim_uses_reference_and_needs_no_live_table(self):
        manifest = json.loads((HOST / 'assets.json').read_bytes())
        policy_assets = [asset for asset in manifest if asset['source'] == 'latchlane.nft.tmpl']
        self.assertEqual({asset['path'] for asset in policy_assets}, {'/etc/latchlane/latchlane.nft', '/usr/local/lib/latchlane/policy-reference.nft'})
        self.assertTrue(all(asset['mode'] == '0600' for asset in policy_assets))
        raw = (HOST / 'latchlane.nft.tmpl').read_bytes().replace(b'@OVERLAY_CIDR@', POLICY['overlay_cidr'].encode()).replace(b'@OVERLAY_HUB@', b'10.77.0.1')
        files = {admin.POLICY: json.dumps(POLICY).encode(), '/etc/latchlane/table-owner.json': json.dumps(POLICY).encode(),
                 '/etc/latchlane/latchlane.nft': raw, '/usr/local/lib/latchlane/policy-reference.nft': raw}
        with patch.object(admin, 'read', side_effect=files.__getitem__), patch.object(admin, 'run') as run:
            self.assertEqual(admin.load_claimed_policy(), POLICY)
            files['/etc/latchlane/latchlane.nft'] += b'# altered candidate\n'
            with self.assertRaises(admin.Rejected): admin.load_claimed_policy()
            self.assertFalse(admin.table_present())
            run.assert_not_called()
            files['/etc/latchlane/latchlane.nft'] = raw
            files['/usr/local/lib/latchlane/policy-reference.nft'] += b'# altered reference\n'
            self.assertFalse(admin.table_present())
            run.assert_not_called()
            del files['/usr/local/lib/latchlane/policy-reference.nft']
            self.assertFalse(admin.table_present())
            run.assert_not_called()


class ActivePendingDurability(unittest.TestCase):
    def test_actual_config_fsync_precedes_applied_in_both_phases(self):
        for verb in ('start', 'restart'):
            for pending in ('replacing', 'replaced_durability_uncertain', 'late', 'healthy', 'failure', 'failure-directory'):
                with self.subTest(verb=verb, pending=pending), tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
                    config, rollout = activation_model(stack, directory)
                    desired = admin.parse(config.read_bytes(), POLICY)
                    admin.save_rollout(pending if pending.startswith('replac') else 'applied', admin.revision(desired))
                    stack.enter_context(patch.object(admin, 'present', return_value=True))
                    stack.enter_context(patch.object(admin, 'live_peers', return_value=desired[1]))
                    real_atomic, real_fsync = admin.atomic, os.fsync
                    events, current = [], []
                    def atomic(path, raw, *args, **kwargs):
                        current.append(path)
                        if path == str(config):
                            self.assertIs(kwargs.get('quiesce'), False)
                        events.append(('begin', path, json.loads(raw)['rollout'] if path == str(rollout) else 'config'))
                        try:
                            result = real_atomic(path, raw, *args, **kwargs)
                            events.append(('durable', path))
                            return result
                        finally:
                            current.pop()
                    def fsync(fd):
                        events.append(('fsync', current[-1]))
                        if current[-1] == str(config) and (pending == 'failure' or pending == 'failure-directory' and stat.S_ISDIR(os.fstat(fd).st_mode)):
                            raise OSError('scratch fsync failure')
                        return real_fsync(fd)
                    def run(argv, **kwargs):
                        events.append(('systemctl', argv[1]))
                        if pending in ('late', 'failure', 'failure-directory') and argv[1] == verb:
                            # Concurrent same-membership publisher survives its
                            # rename before directory fsync; active start is a no-op.
                            config.write_bytes(admin.render(desired))
                            real_atomic(str(rollout), json.dumps({'rollout': 'replacing', 'intended_sha256': admin.revision(desired)}).encode())
                    stack.enter_context(patch.object(admin, 'atomic', side_effect=atomic))
                    # Simulated concurrent publication above is outside our
                    # wrapper; use real fsync for it, trace only active atomic IO.
                    stack.enter_context(patch.object(admin.os, 'fsync', side_effect=lambda fd: fsync(fd) if current else real_fsync(fd)))
                    stack.enter_context(patch.object(admin, 'run', side_effect=run))
                    if pending in ('failure', 'failure-directory'):
                        with self.assertRaisesRegex(admin.Rejected, 'replaced_durability_uncertain' if pending == 'failure-directory' else 'rejected_before_replace'):
                            admin.execute(verb, POLICY)
                        self.assertIn(('systemctl', 'stop'), events)
                        self.assertEqual(json.loads(rollout.read_bytes())['rollout'], 'replacing')
                        self.assertNotIn(('begin', str(rollout), 'applied'), events)
                        continue
                    self.assertEqual(admin.execute(verb, POLICY), {'rollout': 'applied'})
                    writes = [e for e in events if e[:2] == ('durable', str(config))]
                    self.assertEqual(len(writes), 0 if pending == 'healthy' else 1)
                    if writes:
                        persisted = events.index(('durable', str(config)))
                        applied = events.index(('begin', str(rollout), 'applied'))
                        self.assertLess(persisted, applied)
                        self.assertEqual(events[:persisted].count(('fsync', str(config))), 2)
                        systemctl = events.index(('systemctl', verb))
                        self.assertEqual(persisted > systemctl, pending == 'late')
                    self.assertEqual(config.read_bytes(), admin.render(desired))

    def test_late_intent_for_revoked_membership_never_confirms_surviving_config(self):
        for verb in ('start', 'restart'):
            with self.subTest(verb=verb), tempfile.TemporaryDirectory() as directory, ExitStack() as stack:
                config, rollout = activation_model(stack, directory, 2)
                desired = admin.parse(config.read_bytes(), POLICY)
                admin.save_rollout('applied', admin.revision(desired))
                stack.enter_context(patch.object(admin, 'present', return_value=True))
                stack.enter_context(patch.object(admin, 'live_peers', return_value=desired[1]))
                real_atomic = admin.atomic
                def run(argv, **kwargs):
                    if argv[1] == verb:
                        # A removal publisher records new intent, but its old
                        # config survives. Never fsync or bless that old revision.
                        admin.save_rollout('replacing', admin.revision(admin.parse(fixture(1), POLICY)))
                stack.enter_context(patch.object(admin, 'run', side_effect=run))
                atomic = stack.enter_context(patch.object(admin, 'atomic', wraps=real_atomic))
                with self.assertRaisesRegex(admin.Rejected, 'intended_revision_unconfirmed'):
                    admin.execute(verb, POLICY)
                self.assertFalse(any(call.args[0] == str(config) for call in atomic.call_args_list))
                self.assertEqual(json.loads(rollout.read_bytes())['rollout'], 'replacing')
                self.assertEqual(config.read_bytes(), fixture(2))
