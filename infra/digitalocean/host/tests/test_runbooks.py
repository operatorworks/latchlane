"""Offline behavior controls; privileged guest gates remain separate."""

import hashlib
import io
import json
import os
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from support import HOST, ROOT, markdown_block
from types import SimpleNamespace
from unittest.mock import patch


SPARK_STUB = r'''sudo() {
 case "$1" in
 /usr/bin/python3)
  cat >/dev/null
  case "${CASE-missing}" in
   missing) printf 'missing\n' ;;
   owned|copyfail|guardfail) printf 'owned\n' ;;
   unknown) printf 'unexpected\n' ;;
   existence-error|root-stat-error) printf 'missing\n'; return 2 ;;
   *) return 1 ;;
  esac ;;
 test) test "${CASE-}" != guardfail ;;
 install)
  if test "$2" = -d; then
   test "$*" = 'install -d -o root -g root -m 0700 /etc/wireguard' || return 99
   printf 'CREATED\n'
  else printf 'COPIED\n'; test "${CASE-}" != copyfail; fi ;;
 systemctl)
  case "$2" in
   show) printf '%s\n' LoadState=loaded ActiveState=inactive UnitFileState=disabled DropInPaths= FragmentPath=/usr/lib/systemd/system/wg-quick@.service ;;
   start) printf 'START\nACTIVATED\n'; test "${FAIL-}" != start ;;
   is-active) printf 'ACTIVE_CHECK\n'; test "${FAIL-}" != inactive ;;
   enable) printf 'ENABLE\n'; test "${FAIL-}" != enable ;;
   is-enabled) printf 'ENABLED_CHECK\n'; test "${FAIL-}" != enabled ;;
   *) return 99 ;;
  esac ;;
 *) return 99 ;;
 esac
}
rm() { printf 'REMOVED\n'; }
'''


PLAN_STUB = r'''stat() { return 99; }
sha256sum() { return 99; }
latchlane() { if test -n "${VALIDATION_FIXTURE-}"; then cat "$VALIDATION_FIXTURE"; fi; }
terraform() {
 case "$*" in
 *" plan "*) printf 'PLAN\n' >> "$EVENTS"; if test "$MUTATE" = yes; then printf '\n' >> "$INPUTS"; fi ;;
 *" show "*) printf 'SHOW\n' >> "$EVENTS"; printf '{}' ;;
 *) return 99 ;;
 esac
}
pulumi() {
 if test -n "${EVENTS-}"; then printf 'PREVIEW\n' >> "$EVENTS"; fi
 if test -n "${PREVIEW_CALLED-}"; then touch "$PREVIEW_CALLED"; fi
 if test "$MUTATE" = yes; then printf '\n' >> "$INPUTS"; fi
 printf '{}'
}
'''


class RunbooksPublication(unittest.TestCase):

    def test_spark_parent_identity_and_conditional_publication(self):
        source = (HOST.parents[2] / 'docs/linux-peers.md').read_text()
        script = markdown_block('docs/linux-peers.md', '(\ntest \"$SPARK_OTHER_CONTROLLERS_REVIEWED\" = yes &&')
        stub = SPARK_STUB
        for shell in ('bash', 'zsh'):
            for case in ('foreign', 'unsafe', 'parent', 'symlink', 'existence-error',
                         'root-stat-error', 'unknown', 'guardfail', 'missing', 'owned', 'copyfail'):
                with self.subTest(case=case):
                    with tempfile.TemporaryDirectory() as directory:
                        staged = Path(directory) / 'public-dummy'
                        staged.write_text('public dummy')
                        staged.chmod(0o600)
                        result = subprocess.run([shell, '-c', 'SPARK_OTHER_CONTROLLERS_REVIEWED=yes\nSPARK_FIREWALL_COLLISIONS_REVIEWED=yes\n' + stub + script], capture_output=True, timeout=3, env={'CASE': case, 'SPARK_PROFILE': str(staged)})
                    accepted = case in ('owned', 'missing')
                    self.assertEqual(result.returncode == 0, accepted, (case, result.stdout, result.stderr))
                    self.assertEqual(b'ACTIVATED' in result.stdout, accepted)
                    self.assertEqual(b'REMOVED' in result.stdout, accepted)
                    self.assertEqual(b'CREATED' in result.stdout, case == 'missing')
                    self.assertEqual(b'COPIED' in result.stdout, accepted or case == 'copyfail')

    def test_spark_inventory_checks_actual_lstat_results(self):
        source = (HOST.parents[2] / 'docs/linux-peers.md').read_text()
        inventory = source.split("<<'PYTHON'\n", 1)[1].split('\nPYTHON', 1)[0]
        safe_parent = SimpleNamespace(st_uid=0, st_gid=0, st_mode=stat.S_IFDIR | 0o755)
        owned = SimpleNamespace(st_uid=0, st_gid=0, st_mode=stat.S_IFDIR | 0o700)
        cases = {
            'owned': ({}, 'owned'),
            'missing': ({'/etc/wireguard': FileNotFoundError()}, 'missing'),
            'existence-error': ({'/etc/wireguard': PermissionError()}, None),
            'stat-error': ({'/etc/wireguard': OSError()}, None),
            'root-stat-error': ({'/': OSError()}, None),
            'root-missing': ({'/': FileNotFoundError()}, None),
            'etc-stat-error': ({'/etc': OSError()}, None),
            'etc-missing': ({'/etc': FileNotFoundError()}, None),
        }
        for path in ('/', '/etc', '/etc/wireguard'):
            for kind, uid, gid, mode in (
                    ('foreign', 1001, 0, stat.S_IFDIR | 0o700),
                    ('foreign-group', 0, 1001, stat.S_IFDIR | 0o700),
                    ('symlink', 0, 0, stat.S_IFLNK | 0o700),
                    ('file', 0, 0, stat.S_IFREG | 0o700),
                    ('unsafe', 0, 0, stat.S_IFDIR | 0o777)):
                cases[path + kind] = ({path: SimpleNamespace(st_uid=uid, st_gid=gid, st_mode=mode)}, None)
        for case, (changes, expected) in cases.items():
            with self.subTest(case=case):
                seen = []
                def lstat(path):
                    seen.append(path)
                    value = changes.get(path, owned if path == '/etc/wireguard' else safe_parent)
                    if isinstance(value, Exception):
                        raise value
                    return value
                output = io.StringIO()
                with patch.object(os, 'lstat', side_effect=lstat), patch('sys.stdout', output):
                    if expected is None:
                        with self.assertRaises((SystemExit, OSError)):
                            exec(compile(inventory, '<spark inventory>', 'exec'), {})
                        self.assertEqual(output.getvalue(), '')
                    else:
                        exec(compile(inventory, '<spark inventory>', 'exec'), {})
                        self.assertEqual(output.getvalue(), expected + '\n')
                self.assertEqual(seen, ['/', '/etc', '/etc/wireguard'][:len(seen)])


class RunbooksTests(unittest.TestCase):
    def test_alias_safe_init_and_prepare_sequence_in_both_shells(self):
        docs = HOST.parents[2] / 'docs'
        for shell in ('bash', 'zsh'):
            executable = shutil.which(shell)
            if not executable: self.fail('required safe shell control unavailable')
            for name in ('solo-quickstart', 'existing-droplet-hub'):
                source = (docs / (name + '.md')).read_text()
                block = markdown_block('docs/' + name + '.md')
                with tempfile.TemporaryDirectory() as directory:
                    cases = ((True, '10.77.0.0/24', '10.77.0.0/24', 0),
                             (False, '10.77.0.0/24', '10.77.0.0/24', 2),
                             (True, '10.77.0.0/24', '10.231.77.0/24', 1),
                             (True, '10.231.77.0/24', '10.231.77.0/24',
                              0 if name == 'solo-quickstart' else 1))
                    for success, reviewed, cidr, status in cases:
                        root = Path(directory)
                        (root / 'iac').mkdir(exist_ok=True)
                        (root / 'iac/inputs.tfvars.json').write_text(json.dumps({'overlay_cidr': cidr}))
                        # Parse real flags with a tiny CLI stub; no device/state ops.
                        script = "alias ll='ls -l'\nSTATE_DIR=$1\nCIDR=" + reviewed + "\n" + '''latchlane() {
 case "$5" in
 init) return ''' + ('0' if success else '2') + ''' ;;
 infra) printf 'PREPARED\\n' ;;
 esac
}
''' + block
                        # --state-dir value --non-interactive init: verb is $4.
                        script = script.replace('case "$5"', 'case "$4"')
                        result = subprocess.run([executable, '-ic', script, 'fixture', directory], capture_output=True, timeout=4)
                        self.assertEqual(result.returncode, status)
                        self.assertEqual(b'PREPARED' in result.stdout, success)
                        self.assertNotIn(b'parse error', result.stderr)
            source = (docs / 'linux-peers.md').read_text()
            definition = next(line for line in source.splitlines() if line.startswith('latchlane_cli()'))
            result = subprocess.run([executable, '-ic', "alias ll='ls -l'\nlatchlane() { return 0; }\n" + definition + '\nlatchlane_cli peer list --json'], capture_output=True, timeout=4)
            self.assertEqual(result.returncode, 0)

    def test_spark_inventory_ack_blocks_before_any_effect(self):
        source = (HOST.parents[2] / 'docs/linux-peers.md').read_text()
        script = markdown_block('docs/linux-peers.md', '(\ntest "$SPARK_OTHER_CONTROLLERS_REVIEWED"')
        for shell in ('bash', 'zsh'):
            for missing in ('SPARK_OTHER_CONTROLLERS_REVIEWED', 'SPARK_FIREWALL_COLLISIONS_REVIEWED'):
                setup = 'SPARK_OTHER_CONTROLLERS_REVIEWED=yes\nSPARK_FIREWALL_COLLISIONS_REVIEWED=yes\nunset ' + missing + '\n'
                result = subprocess.run([shell, '-c', setup + 'sudo() { printf "UNEXPECTED_EFFECT\\n"; }\n' + script], capture_output=True, timeout=3)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(b'UNEXPECTED_EFFECT', result.stdout)
        for required in ('NetworkManager', 'systemd-networkd', 'unreadable', '/run/systemd/network', 'connection.interface-name'):
            self.assertIn(required, source)


    def test_spark_start_confirmation_precedes_enable_and_stage_cleanup(self):
        script = markdown_block('docs/linux-peers.md', '(\ntest "$SPARK_OTHER_CONTROLLERS_REVIEWED"')
        stub = SPARK_STUB
        with tempfile.TemporaryDirectory() as directory:
            profile = Path(directory) / 'public-dummy'
            profile.write_text('public dummy')
            profile.chmod(0o600)
            for shell in ('bash', 'zsh'):
                for failure in ('start', 'inactive', 'enable', 'enabled', 'none'):
                    result = subprocess.run([shell, '-c', stub + script], capture_output=True, timeout=5,
                        env={**os.environ, 'FAIL': failure, 'SPARK_PROFILE': str(profile), 'SPARK_FIREWALL_COLLISIONS_REVIEWED': 'yes', 'SPARK_OTHER_CONTROLLERS_REVIEWED': 'yes'})
                    self.assertEqual(result.returncode == 0, failure == 'none')
                    events = result.stdout.decode().splitlines()
                    self.assertEqual('ENABLE' in events, failure not in ('start', 'inactive'))
                    self.assertEqual('REMOVED' in events, failure == 'none')
                    if failure == 'none':
                        self.assertLess(events.index('ACTIVE_CHECK'), events.index('ENABLE'))
                        self.assertLess(events.index('ENABLED_CHECK'), events.index('REMOVED'))

    def test_fresh_remote_transfer_exact_bash_zsh_and_unrelated_symlink_preserved(self):
        script = markdown_block('docs/solo-quickstart.md', 'hub_transfer= &&')
        stub = '''stat() { return 99; }
sha256sum() { return 99; }
ssh() {
 case "$2" in
 *mktemp*)
   test "$FAIL" != staging || return 1
   if test -n "$REMOTE_OUTPUT"; then printf '%s\\n' "$REMOTE_OUTPUT"; else (cd "$REMOTE" && /bin/sh -c "$2"); fi ;;
 *) (cd "$REMOTE" && /bin/sh -c "$2") ;;
 esac
}
scp() {
 test "$FAIL" != transfer || return 1
 printf 'COPY\\n' >> "$EVENTS"
 cp -p -- "$2" "$REMOTE/${3#*:}"
}
'''
        status_ok = {'rollout': 'applied', 'interface_present': True, 'table_present': True}
        for shell in ('bash', 'zsh'):
            for failure in ('none', 'staging', 'transfer', 'install', 'enable', 'start', 'status', 'pending', 'malformed', 'missing-interface', 'missing-table', 'permissions', 'symlink', 'foreign', 'output-slash', 'output-shell', 'output-lines'):
                with self.subTest(shell=shell, failure=failure), tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    remote, unrelated, bindir = root / 'remote', root / 'unrelated', root / 'bin'
                    for path in (remote, unrelated, bindir): path.mkdir()
                    unrelated.chmod(0o755)
                    sentinel = unrelated / 'wg0.conf'
                    sentinel.write_text('old public dummy')
                    (remote / '.latchlane-transfer').symlink_to(unrelated, target_is_directory=True)
                    profile = root / 'public-dummy'
                    profile.write_text('new public dummy')
                    profile.chmod(0o644 if failure == 'permissions' else 0o600)
                    selected = profile
                    if failure == 'symlink':
                        selected = root / 'profile-link'
                        selected.symlink_to(profile)
                    # Model only foreign ownership in the local Python precheck, without chown.
                    local_script = script.replace('s.st_uid == os.geteuid()', 's.st_uid == -1') if failure == 'foreign' else script
                    sudo = bindir / 'sudo'
                    sudo.write_text('''#!/bin/sh
case "$*" in
 *"latchlane-admin install") cat > "$REMOTE/installed-public"; test "$FAIL" != install ;;
 *"latchlane-admin enable") test "$FAIL" != enable ;;
 *"latchlane-admin start") test "$FAIL" != start ;;
 *"latchlane-admin status") printf '%s\\n' "$STATUS"; test "$FAIL" != status ;;
 *) exit 99 ;;
esac
''')
                    sudo.chmod(0o700)
                    status = {**status_ok}
                    if failure == 'pending': status['rollout'] = 'rollout_pending'
                    if failure == 'missing-interface': status['interface_present'] = False
                    if failure == 'missing-table': status['table_present'] = False
                    output = {'output-slash': '../unrelated', 'output-shell': '.latchlane-transfer.abc;false',
                              'output-lines': '.latchlane-transfer.abcdefghij\nextra'}.get(failure, '')
                    events = root / 'events'
                    env = {**os.environ, 'PATH': str(bindir) + ':' + os.environ['PATH'], 'FAIL': failure,
                           'REMOTE': str(remote), 'EVENTS': str(events), 'HUB_PROFILE': str(selected),
                           'HUB_SSH': 'fixture', 'REMOTE_OUTPUT': output,
                           'STATUS': 'malformed' if failure == 'malformed' else json.dumps(status)}
                    receipt = root / 'receipt'
                    checked = 'hub_transfer=stale\n' + stub + local_script + "\nrollout_exit=$?\nprintf '%s' \"$hub_transfer\" > \"$RECEIPT\"\nexit \"$rollout_exit\""
                    result = subprocess.run([shell, '-c', checked], env={**env, 'RECEIPT': str(receipt)}, capture_output=True, timeout=5)
                    retained = receipt.read_text()
                    if failure in ('permissions', 'symlink', 'foreign', 'staging', 'output-slash', 'output-shell', 'output-lines'):
                        self.assertEqual(retained, '')
                    else:
                        self.assertRegex(retained, r'^\.latchlane-transfer\.[A-Za-z0-9]{10}$')
                    self.assertEqual(result.returncode == 0, failure == 'none')
                    self.assertEqual(sentinel.read_text(), 'old public dummy')
                    self.assertEqual(stat.S_IMODE(unrelated.stat().st_mode), 0o755)
                    self.assertTrue((remote / '.latchlane-transfer').is_symlink())
                    if failure in ('permissions', 'symlink', 'foreign', 'staging', 'output-slash', 'output-shell', 'output-lines'):
                        self.assertFalse(events.exists(), 'unsafe attempt reached profile write')
                    transfers = list(remote.glob('.latchlane-transfer.*'))
                    if failure == 'none':
                        self.assertEqual(transfers, [])
                        self.assertEqual(json.loads(result.stdout), status_ok)
                    elif failure in ('install', 'enable', 'start', 'status', 'pending', 'malformed', 'missing-interface', 'missing-table'):
                        self.assertEqual(len(transfers), 1)
                        self.assertEqual(stat.S_IMODE(transfers[0].stat().st_mode), 0o700)
                        self.assertEqual((transfers[0] / 'wg0.conf').read_bytes(), profile.read_bytes())

    def test_portable_plan_blocks_recheck_original_binding_after_provider_mutation(self):
        terraform = markdown_block('infra/digitalocean/README.md', 'umask 077\nlatchlane')
        source = (ROOT / 'infra/digitalocean/README.md').read_text()
        pulumi = markdown_block('infra/digitalocean/README.md', 'check_pulumi_binding()')
        # The inspector is replaced only at its boundary; provider shims never contact a provider.
        terraform = terraform[:terraform.index('python3 "$WORKDIR/')]
        terraform = terraform.rstrip().removesuffix('&&')
        stub = PLAN_STUB + '\nlatchlane_tf() { \"$@\"; }\nlatchlane_pulumi() { \"$@\"; }\n'
        for shell in ('bash', 'zsh'):
            for engine, script in (('terraform', terraform), ('pulumi', pulumi)):
                for mutate in (False, True):
                    with self.subTest(engine=engine, mutate=mutate), tempfile.TemporaryDirectory() as directory:
                        root = Path(directory)
                        original, fixture_record, approval = root / 'inputs', root / 'validation-fixture', root / 'approval'
                        original.write_text('{}')
                        digest = hashlib.sha256(original.read_bytes()).hexdigest()
                        fixture_record.write_text(json.dumps({'inputs_sha256': digest, 'effective_inputs': {}}))
                        approval.write_text(json.dumps({'inputs_sha256': digest, 'target': 'existing', 'stack_urn': 'urn:pulumi:fixture'}))
                        for record in (fixture_record, approval): record.chmod(0o600)
                        env = {**os.environ, 'INPUTS': str(original), 'LATCHLANE_IAC_INPUTS': str(original),
                            'VALIDATION_FIXTURE': str(fixture_record), 'INPUTS_VALIDATION': str(root / 'validation'),
                            'APPROVAL_RECORD': str(approval), 'EFFECTIVE_INPUTS': str(root / 'effective.tfvars.json'),
                            'PLAN': str(root / 'plan'), 'PLAN_JSON': str(root / 'plan.json'), 'EVENTS': str(root / 'events'),
                            'TARGET': 'existing', 'RECORDED_TARGET': 'existing', 'SELECTED_STACK_URN': 'urn:pulumi:fixture',
                            'TF_DIR': 'fixture', 'PULUMI_DIR': 'fixture', 'STACK': 'fixture', 'MUTATE': 'yes' if mutate else 'no'}
                        result = subprocess.run([shell, '-c', stub + script], env=env, capture_output=True, timeout=5)
                        self.assertEqual(result.returncode == 0, not mutate)
                        events = (root / 'events').read_text()
                        self.assertIn('PLAN' if engine == 'terraform' else 'PREVIEW', events)
                        if mutate: self.assertNotIn('SHOW', events)

    def test_failed_refresh_clears_selected_report_and_stops_prepare_workflow(self):
        preflight_block = markdown_block('docs/existing-droplet-hub.md', 'CURRENT_REPORT= &&')
        stub = '''python3() {
 case "$*" in
 *preflight.py*) test "$FAIL" = no ;;
 *prepare-install.py*) printf 'PREPARE\\n' ;;
 *) return 99 ;;
 esac
}
'''
        for shell in ('bash', 'zsh'):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                old = root / 'old-report'
                old.write_text('immutable old report')
                for failed in (False, True):
                    script = stub + preflight_block + '\nif test -n "$CURRENT_REPORT"; then python3 prepare-install.py --report "$CURRENT_REPORT"; else exit 1; fi\n'
                    result = subprocess.run([shell, '-c', script], capture_output=True, timeout=5,
                        env={**os.environ, 'FAIL': 'yes' if failed else 'no', 'EVIDENCE_ROOT': str(root), 'CURRENT_REPORT': str(old)})
                    self.assertEqual(result.returncode == 0, not failed)
                    self.assertEqual(b'PREPARE' in result.stdout, not failed)
                    self.assertEqual(old.read_text(), 'immutable old report')


    def test_standalone_pulumi_capture_uses_recorded_input_hash(self):
        source = (HOST.parents[2] / 'infra/digitalocean/README.md').read_text()
        script = markdown_block('infra/digitalocean/README.md', 'check_pulumi_binding()')
        stubs = PLAN_STUB + '\nlatchlane_pulumi() { "$@"; }\n'
        for shell in ('bash', 'zsh'):
            for mismatch in ('none', 'input', 'target', 'stack'):
                with self.subTest(mismatch=mismatch), tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    original, record = root / 'inputs', root / 'record'
                    original.write_bytes(b'{}\n')
                    record.write_text(json.dumps({'inputs_sha256': hashlib.sha256(original.read_bytes()).hexdigest(), 'target': 'existing', 'stack_urn': 'urn:pulumi:fixture::fixture::pulumi:pulumi:Stack::fixture'}))
                    if mismatch == 'input': original.write_bytes(b'{}\n\n')
                    env = {'PATH': os.environ['PATH'], 'APPROVAL_RECORD': str(record), 'INPUTS': str(original), 'LATCHLANE_IAC_INPUTS': str(original),
                           'INPUTS_VALIDATION': str(root / 'validation'), 'TARGET': 'new' if mismatch == 'target' else 'existing',
                           'RECORDED_TARGET': 'existing', 'SELECTED_STACK_URN': 'urn:pulumi:other::fixture::pulumi:pulumi:Stack::other' if mismatch == 'stack' else 'urn:pulumi:fixture::fixture::pulumi:pulumi:Stack::fixture', 'PULUMI_DIR': 'fixture', 'STACK': 'fixture', 'PLAN_JSON': str(root / 'preview'), 'PREVIEW_CALLED': str(root / 'called')}
                    result = subprocess.run([shell, '-c', stubs + script], env=env, capture_output=True, timeout=3)
                    self.assertEqual(result.returncode, 0 if mismatch == 'none' else 1)
                    self.assertEqual((root / 'called').exists(), mismatch == 'none')

    def test_spark_protected_stage_before_any_effect(self):
        source = (HOST.parents[2] / 'docs/linux-peers.md').read_text()
        script = markdown_block('docs/linux-peers.md', '(\ntest "$SPARK_OTHER_CONTROLLERS_REVIEWED"')
        stub = SPARK_STUB
        for shell in ('bash', 'zsh'):
            with tempfile.TemporaryDirectory() as directory:
                staged = Path(directory) / 'public-dummy'
                link = Path(directory) / 'symlink'
                link.symlink_to(staged)
                for mode, kind, accepted in ((0o600, 'regular', True), (0o644, 'regular', False),
                        (0o600, 'symlink', False), (0o600, 'missing', False), (0o600, 'foreign', False)):
                    staged.write_text('public dummy')
                    staged.chmod(mode)
                    # Substitute only the effective UID ownership fact for an unreachable foreign UID.
                    ownership = 'test() { if [ "$1" = -O ]; then return 1; fi; /usr/bin/test "$@"; }\n' if kind == 'foreign' else ''
                    path = link if kind == 'symlink' else Path(directory) / 'missing' if kind == 'missing' else staged
                    result = subprocess.run([shell, '-c', 'SPARK_OTHER_CONTROLLERS_REVIEWED=yes\nSPARK_FIREWALL_COLLISIONS_REVIEWED=yes\n' + stub + ownership + script], capture_output=True,
                                            env={'SPARK_PROFILE': str(path)}, timeout=3)
                    self.assertEqual(result.returncode == 0, accepted)
                    for effect in (b'COPIED', b'REMOVED', b'ACTIVATED'):
                        self.assertEqual(effect in result.stdout, accepted)


class PeerAttemptRecovery(unittest.TestCase):
    def test_deck_current_import_selection_and_inactive_proof_bash_zsh(self):
        script = markdown_block('docs/linux-peers.md', 'DECK_UUID= &&')
        old = '11111111-1111-1111-1111-111111111111'
        new = '22222222-2222-2222-2222-222222222222'
        extra = '33333333-3333-3333-3333-333333333333'
        stub = r'''nmcli() {
 printf '%s\n' "$*" >> "$EVENTS"
 case "$*" in
 '-g UUID connection show')
  if test ! -e "$COUNT"; then
   : > "$COUNT"
   test "$CASE" != before-failed || return 1
   if test "$CASE" = before-malformed; then printf 'invalid\n'; else printf '%s\n' "$OLD"; fi
  else
   test "$CASE" != after-failed || return 1
   printf '%s\n' "$OLD"
   test "$CASE" = no-new || printf '%s\n' "$NEW"
   test "$CASE" != ambiguous || printf '%s\n' "$EXTRA"
  fi ;;
 'connection import type wireguard file '*)
  test "$LC_ALL" = C || return 99
  test "$CASE" != import-failed || return 1
  case "$CASE" in
   receipt-missing) true ;;
   receipt-malformed) printf 'unrecognized output\n' ;;
   receipt-mismatch) printf "Connection 'll-deck' (%s) successfully added.\n" "$EXTRA" ;;
   receipt-ambiguous) printf "Connection 'll-deck' (%s) successfully added.\nConnection 'other' (%s) successfully added.\n" "$NEW" "$EXTRA" ;;
   *) printf "Connection 'll-deck' (%s) successfully added.\n" "$NEW" ;;
  esac ;;
 'connection modify uuid '*) test "$CASE" != modify-failed ;;
 'connection down uuid '*) test "$CASE" != down-active && test "$CASE" != already-inactive ;;
 '-g UUID connection show --active')
  test "$CASE" != active-failed || return 1
  if test "$CASE" = down-active; then printf '%s\n' "$NEW"; fi ;;
 '-g connection.autoconnect connection show uuid '*)
  test "$CASE" != query-failed || { printf 'no\n'; return 1; }
  if test "$CASE" = autoconnect; then printf 'yes\n'; else printf 'no\n'; fi ;;
 *) return 99 ;;
 esac
}
'''
        for shell in ('bash', 'zsh'):
            for case in ('healthy', 'already-inactive', 'import-failed', 'before-failed', 'before-malformed',
                         'receipt-missing', 'receipt-malformed', 'receipt-mismatch', 'receipt-ambiguous', 'after-failed', 'ambiguous', 'no-new', 'modify-failed', 'down-active', 'active-failed', 'autoconnect', 'query-failed'):
                with self.subTest(shell=shell, case=case), tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    root.chmod(0o700)
                    profile = root / 'll-deck.conf'
                    profile.write_text('public dummy')
                    profile.chmod(0o600)
                    env = {**os.environ, 'CASE': case, 'OLD': old, 'NEW': new, 'EXTRA': extra,
                        'DECK_UUID': old, 'DECK_PROFILE': str(profile), 'TMPDIR': directory,
                        'EVENTS': str(root / 'events'), 'COUNT': str(root / 'count')}
                    result = subprocess.run([shell, '-c', stub + script], env=env, capture_output=True, timeout=5)
                    self.assertEqual(result.returncode == 0, case in ('healthy', 'already-inactive'), result.stderr)
                    events = (root / 'events').read_text().splitlines()
                    self.assertFalse(any(('uuid ' + old) in e for e in events))
                    touched = any(e.startswith('connection modify') for e in events)
                    self.assertEqual(touched, case not in ('receipt-missing', 'receipt-malformed', 'receipt-mismatch', 'receipt-ambiguous', 'import-failed', 'before-failed', 'before-malformed', 'after-failed', 'ambiguous', 'no-new'))
                    if case == 'modify-failed': self.assertFalse(any(e.startswith('connection down') for e in events))
                    self.assertFalse(any('delete' in e for e in events))
                    self.assertTrue(profile.exists())

    def test_spark_recovery_proves_profile_unit_before_effect_and_rechecks(self):
        script = markdown_block('docs/linux-peers.md', 'test "$SPARK_FIRST_ENROLLMENT_RECOVERY_APPROVED"')
        stub = r'''sudo() {
 case "$1" in
 systemctl)
  case "$2" in
  show)
   printf 'LoadState=loaded\nDropInPaths=\nNeedDaemonReload=no\n'
   if test "$CASE" = unit; then printf 'FragmentPath=/etc/systemd/system/foreign.service\n'; else printf 'FragmentPath=/usr/lib/systemd/system/wg-quick@.service\n'; fi ;;
  stop|disable|reset-failed)
   test "$*" = "systemctl $2 wg-quick@wg0" || return 99
   printf '%s\n' "$2" >> "$EVENTS"
   test "$CASE" != "$2-failed" ;;
  *) return 99 ;;
  esac ;;
 test)
  if test "$CASE" = symlink && test "$2" = '!' && test "$3" = -L && test "$4" = /etc/wireguard/wg0.conf; then return 1; fi
  if test "$CASE" = active && test "$4" = /sys/class/net/wg0; then return 1; fi
  return 0 ;;
 stat)
  if test "$4" = /etc/wireguard; then printf '0:0:700\n'
  elif test "$CASE" = foreign; then printf '1002:0:600:1\n'
  else printf '0:0:600:1\n'; fi ;;
 cmp)
  if test "$CASE" = mismatch; then return 1; fi
  if test "$CASE" = late && test -e "$COMPARE"; then return 1; fi
  : > "$COMPARE" ;;
 rm) printf 'remove\n' >> "$EVENTS" ;;
 *) return 99 ;;
 esac
}
'''
        for shell in ('bash', 'zsh'):
            for case in ('healthy', 'unit', 'mismatch', 'foreign', 'symlink', 'late', 'active', 'stage-symlink', 'collision-unproven', 'stop-failed', 'disable-failed', 'reset-failed-failed'):
                with self.subTest(shell=shell, case=case), tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    root.chmod(0o700)
                    profile = root / 'stage'
                    profile.write_text('public dummy')
                    profile.chmod(0o600)
                    if case == 'stage-symlink':
                        link = root / 'link'
                        link.symlink_to(profile)
                        profile = link
                    env = {**os.environ, 'CASE': case, 'SPARK_FIREWALL_COLLISIONS_REVIEWED': 'no' if case == 'collision-unproven' else 'yes', 'SPARK_FIRST_ENROLLMENT_RECOVERY_APPROVED': 'yes',
                        'SPARK_PROFILE': str(profile), 'EVENTS': str(root / 'events'), 'COMPARE': str(root / 'compare')}
                    result = subprocess.run([shell, '-c', stub + script], env=env, capture_output=True, timeout=5)
                    events = (root / 'events').read_text().splitlines() if (root / 'events').exists() else []
                    self.assertEqual(result.returncode == 0, case == 'healthy', result.stderr)
                    if case in ('unit', 'mismatch', 'foreign', 'symlink', 'stage-symlink', 'collision-unproven'): self.assertEqual(events, [])
                    elif case in ('active', 'stop-failed'): self.assertEqual(events, ['stop'])
                    elif case == 'disable-failed': self.assertEqual(events, ['stop', 'disable'])
                    elif case == 'reset-failed-failed': self.assertEqual(events, ['stop', 'disable', 'reset-failed'])
                    elif case == 'late': self.assertEqual(events, ['stop', 'disable', 'reset-failed'])
                    else: self.assertEqual(events, ['stop', 'disable', 'reset-failed', 'remove'])

    def test_existing_tools_resolve_reviewed_workdir_from_unrelated_cwd(self):
        inspect = markdown_block('docs/existing-droplet-hub.md', 'host/inspect-actions.py')
        preflight = markdown_block('docs/existing-droplet-hub.md', 'CURRENT_REPORT= &&')
        prepare = markdown_block('docs/existing-droplet-hub.md', 'host/prepare-install.py')
        for shell in ('bash', 'zsh'):
            with self.subTest(shell=shell), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                reviewed, unrelated = root / 'reviewed', root / 'unrelated'
                unrelated.mkdir()
                tools = reviewed / 'infra/digitalocean/host'
                tools.mkdir(parents=True)
                events = root / 'events'
                for name in ('inspect-actions.py', 'preflight.py', 'prepare-install.py'):
                    (tools / name).write_text('''import os, sys
from pathlib import Path
with open(os.environ['EVENTS'], 'a') as f: f.write(Path(__file__).name + '\\n')
if Path(__file__).name == 'preflight.py':
    p = Path(sys.argv[sys.argv.index('--evidence-dir') + 1]) / 'report.json'
    p.write_text('{}')
    p.chmod(0o600)
if Path(__file__).name == 'prepare-install.py':
    p = Path(sys.argv[sys.argv.index('--report') + 1])
    assert p.is_file() and p.stat().st_mode & 0o777 == 0o600
''')
                env = {**os.environ, 'WORKDIR': str(reviewed), 'EVIDENCE_ROOT': str(root), 'EVENTS': str(events)}
                script = '(\n' + inspect + '\n) &&\n' + preflight + ' &&\n' + prepare
                result = subprocess.run([shell, '-c', script], cwd=unrelated, env=env, capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(events.read_text().splitlines(), ['inspect-actions.py', 'preflight.py', 'prepare-install.py'])
