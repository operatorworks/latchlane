package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestExecutableIO(t *testing.T) {
	base := physicalTempDir(t)
	binary := filepath.Join(base, "latchlane")
	build := exec.Command("go", "build", "-o", binary, "../../cmd/latchlane")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build executable: %v: %s", err, output)
	}

	// Use real TTY streams, with CI unset and no terminal query responder.
	// Python's standard PTY tools keep this independent of a UI dependency.
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal("python3 is required for the executable PTY regression")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	probe := exec.CommandContext(ctx, python, "-c", `
import copy, errno, fcntl, ipaddress, json, os, pty, select, selectors, shutil, struct, subprocess, sys, termios, time
binary, state, fixture_file = sys.argv[1:]
env = dict(os.environ)
env.pop('CI', None)
env['TERM'] = 'xterm-256color'
def run(args, prompt=None, answer=None, during_prompt=None):
    om, osub = pty.openpty()
    em, esub = pty.openpty()
    child = subprocess.Popen([binary, '--state-dir', state] + args,
        stdin=osub, stdout=osub, stderr=esub, env=env, start_new_session=True,
        preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0))
    os.close(osub)
    os.close(esub)
    streams = [bytearray(), bytearray()]
    selector = selectors.DefaultSelector()
    selector.register(om, selectors.EVENT_READ, 0)
    selector.register(em, selectors.EVENT_READ, 1)
    deadline = time.monotonic() + 2
    sent = False
    try:
        while selector.get_map():
            if time.monotonic() >= deadline:
                raise AssertionError('executable stalled or queried terminal before main')
            for key, _ in selector.select(0.05):
                try:
                    data = os.read(key.fd, 4096)
                except OSError as e:
                    if e.errno != errno.EIO: raise
                    data = b''
                if not data:
                    selector.unregister(key.fd)
                else:
                    streams[key.data].extend(data)
            if prompt and not sent and prompt in streams[0]:
                if during_prompt:
                    during_prompt()
                elif prompt == b'Retire this peer?':
                    listing = subprocess.run([binary, '--state-dir', state, '--non-interactive', 'peer', 'list', '--json'], capture_output=True, timeout=1)
                    assert listing.returncode == 0 and len(json.loads(listing.stdout)['peers']) == 1
                    if answer == b'yes\n':
                        mutation = subprocess.run([binary, '--state-dir', state, '--non-interactive', 'peer', 'add', 'sidecar', '--json'], capture_output=True, timeout=1)
                        assert mutation.returncode == 0
                os.write(om, answer)
                sent = True
        code = child.wait(timeout=max(0.01, deadline - time.monotonic()))
        if prompt: assert sent, 'interactive prompt missing'
        return code, bytes(streams[0]), bytes(streams[1])
    finally:
        if child.poll() is None:
            child.kill()
        child.wait()
        selector.close()
        os.close(om)
        os.close(em)
for output in [['--output='], ['--output', '']]:
    code, out, err = run(['peer', 'qr', 'phone'] + output)
    assert code == 2 and not out and b'nonempty file path' in err, 'empty output did not fail as input'
    assert not os.path.exists(state), 'empty output created state'
code, out, err = run(['--non-interactive', 'init', '--tier', 'solo', '--json'])
assert code == 0 and json.loads(out)['revision'] == 1 and not err
endpoint = str(ipaddress.ip_network(json.loads(out)['overlay_cidr']).broadcast_address + 1) + ':51820'
code, out, err = run(['--non-interactive', 'peer', 'list', '--json'])
assert code == 0 and json.loads(out)['peers'] == [] and not err
code, out, err = run(['--non-interactive', 'init', 'extra', '--json'])
assert code == 2 and not out and json.loads(err)['error']
code, out, err = run(['--non-interactive', 'peer', 'add', 'phone', '--json'])
assert code == 0 and json.loads(out)['name'] == 'phone' and not err
statefile = os.path.join(state, 'state.json')
with open(statefile, 'rb') as f: original = f.read()
for output in [['--output='], ['--output', '']]:
    code, out, err = run(['peer', 'qr', 'phone', '--endpoint', endpoint] + output)
    assert code == 2 and not out and b'nonempty file path' in err, 'empty output did not fail as input'
    assert b'\x1b[?1049$p' not in out+err and '▀'.encode() not in out+err, 'empty output entered terminal display'
    with open(statefile, 'rb') as f: assert f.read() == original, 'empty output changed state'
    assert sorted(os.listdir(state)) == ['.lock', 'state.json'], 'empty output created artifacts'
record = json.loads(original)
record['network']['peers'][0]['address'] = str(ipaddress.ip_address(record['network']['peers'][0]['address'])+1)
damaged = json.dumps(record).encode()
with open(statefile, 'wb') as f: f.write(damaged)
for args in [['peer', 'list', '--json'], ['peer', 'add', 'laptop', '--json'], ['render', 'hub', '--json'],
             ['render', 'peer', 'phone', '--endpoint', endpoint, '--json'],
             ['peer', 'qr', 'phone', '--endpoint', endpoint, '--output', os.path.join(state, 'gap.png')]]:
    code, out, err = run(['--non-interactive']+args)
    assert code == 1 and not out and b'recover' in err.lower(), 'gap state did not fail with recovery error'
    assert record['network']['hub']['private'].encode() not in err and record['network']['peers'][0]['key']['private'].encode() not in err, 'gap diagnostic leaked identity'
    with open(statefile, 'rb') as f: assert f.read() == damaged, 'gap rejection changed state'
    assert sorted(os.listdir(state)) == ['.lock', 'state.json'], 'gap rejection exported artifacts'
with open(statefile, 'wb') as f: f.write(original)
code, out, err = run(['peer', 'qr', 'phone', '--endpoint', endpoint])
assert code == 1 and b'Unable to display QR' in err and b'\x1b[?1049$p' not in out, 'ordinary too-small terminal lost its diagnostic'
# A separate full stderr pipe must not delay failures before or after entry.
for action in ['timeout', 'negative', 'enter', 'shrink', 'initial-set', 'initial-timeout']:
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 80, 120, 0, 0))
    saved = termios.tcgetattr(slave)
    readerr, writeerr = os.pipe()
    os.set_blocking(writeerr, False)
    for chunk in [b'X'*4096, b'X']:
        while True:
            try: os.write(writeerr, chunk)
            except BlockingIOError: break
    os.set_blocking(writeerr, True)
    child = subprocess.Popen([binary, '--state-dir', state, 'peer', 'qr', 'phone', '--endpoint', endpoint],
        stdin=slave, stdout=slave, stderr=writeerr, env=env, start_new_session=True,
        preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0))
    data = bytearray()
    initial_replied = False
    triggered = False
    deadline = time.monotonic()+1.6
    try:
        while child.poll() is None:
            assert time.monotonic() < deadline, 'QR failure or cancellation blocked on separate stderr'
            if select.select([master], [], [], .01)[0]: data.extend(os.read(master, 65536))
            if not initial_replied and data.count(b'\x1b[?1049$p') == 1:
                initial_replied = True
                if action.startswith('initial-'):
                    triggered = True
                    if action == 'initial-set': os.write(master, b'\x1b[?1049;1$y')
                else: os.write(master, b'\x1b[?1049;2$y')
            if not triggered and data.count(b'\x1b[?1049$p') == 2:
                triggered = True
                if action == 'negative': os.write(master, b'\x1b[?1049;0$y')
                elif action == 'enter': os.write(master, b'\r')
                elif action == 'shrink':
                    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 1, 1, 0, 0))
                    child.send_signal(__import__('signal').SIGWINCH)
        assert triggered and child.wait(timeout=.1) == (1 if action in ['timeout', 'negative', 'initial-set', 'initial-timeout'] else 0), 'QR exit status incorrect'
        assert termios.tcgetattr(slave) == saved, 'QR failure leaked terminal mode'
        while select.select([master], [], [], 0)[0]: data.extend(os.read(master, 65536))
        assert '▀'.encode() not in data, 'unconfirmed terminal received pixels'
        if action.startswith('initial-'):
            assert b'\x1b[?1049h' not in data and b'\x1b[?1049l' not in data and b'\x1b[2J' not in data, 'initial refusal modified inherited screen'
        else:
            assert data.count(b'\x1b[?1049$p') == 2 and b'\x1b[?1049l' in data, 'post-entry failure omitted confirmation or exit'
        listing = subprocess.run([binary, '--state-dir', state, '--non-interactive', 'peer', 'list', '--json'], capture_output=True, timeout=1)
        assert listing.returncode == 0, 'QR failure retained state lock'
        with open(statefile, 'rb') as f: assert f.read() == original, 'QR failure changed state'
        # No reads from readerr occurred before exit and restoration checks.
        os.set_blocking(readerr, False)
        errdata = bytearray()
        while select.select([readerr], [], [], 0)[0]: errdata.extend(os.read(readerr, 65536))
        assert errdata and all(b == ord('X') for b in errdata), 'sensitive phase wrote a diagnostic'
    finally:
        if child.poll() is None: child.kill()
        child.wait()
        for fd in [master, slave, readerr, writeerr]: os.close(fd)
for tty in [False, True]:
    png = os.path.join(state, 'explicit-'+str(tty)+'.png')
    args = ['peer', 'qr', 'phone', '--endpoint', endpoint, '--output', png]
    if tty:
        code, out, err = run(args)
    else:
        result = subprocess.run([binary, '--state-dir', state]+args, capture_output=True, env=env, timeout=2)
        code, out, err = result.returncode, result.stdout, result.stderr
    assert code == 0 and not err, 'explicit PNG failed'
    with open(png, 'rb') as f: assert f.read(8) == b'\x89PNG\r\n\x1a\n', 'PNG signature missing'
    assert os.stat(png).st_mode & 0o777 == 0o600, 'PNG not protected'
    os.unlink(png)
for rel in ['state.json/qr.png', '.lock/qr.png', 'rendered/wg0.conf/qr.png', 'rendered/peers/future.conf/qr.png', 'iac/inputs.tfvars.json/qr.png', 'new/.latchlane-reserved/qr.png', '.latchlane-reserved.png']:
    code, out, err = run(['--non-interactive', 'peer', 'qr', 'phone', '--endpoint', endpoint, '--output', os.path.join(state, rel)])
    assert code == 2 and not out
assert sorted(os.listdir(state)) == ['.lock', 'state.json'], 'rejected QR output created parents'
code, out, err = run(['peer', 'remove', 'phone'], b'Retire this peer?', b'n\n')
assert code == 2 and b'canceled' in err
code, out, err = run(['--non-interactive', 'peer', 'list', '--json'])
assert code == 0 and len(json.loads(out)['peers']) == 1 and not err
code, out, err = run(['peer', 'remove', 'phone'], b'Retire this peer?', b'yes\n')
assert code == 0 and not err
code, out, err = run(['--non-interactive', 'peer', 'list', '--json'])
assert code == 0 and [p['name'] for p in json.loads(out)['peers']] == ['sidecar'] and not err

# Public identity, lease and status must survive human think-time. All state
# and export snapshots stay in memory; failure messages never contain payloads.
main_state = state
def setup(args, root=None):
    result = subprocess.run([binary, '--state-dir', root or state, '--non-interactive']+args,
        capture_output=True, env=env, timeout=2)
    assert result.returncode == 0, 'confirmation fixture command failed'
    return json.loads(result.stdout)
def snapshot(root):
    result = {}
    for parent, dirs, files in os.walk(root):
        for path in [parent]+[os.path.join(parent, name) for name in files]:
            info = os.lstat(path)
            data = open(path, 'rb').read() if os.path.isfile(path) else None
            result[os.path.relpath(path, root)] = (info.st_dev, info.st_ino, info.st_mode, data)
    return result
for scenario in ['unrelated-network', 'peer-key', 'peer-lease', 'restored-active',
                 'unrelated-add', 'unrelated-retire', 'same-retirement', 'already-retired', 'identical-backup', 'cancel', 'eof']:
    state = main_state+'-'+scenario
    setup(['init', '--tier', 'solo', '--json'])
    setup(['peer', 'add', 'phone', '--json'])
    setup(['peer', 'add', 'sidecar', '--json'])
    setup(['render', 'peer', 'phone', '--endpoint', endpoint, '--json'])
    statefile = os.path.join(state, 'state.json')
    export = os.path.join(state, 'rendered', 'peers', 'phone.conf')
    active_record = json.load(open(statefile))
    if scenario in ['restored-active', 'already-retired']:
        setup(['peer', 'remove', 'phone', '--yes', '--json'])
        with open(export, 'wb') as f: f.write(b'NONSECRET retained export')
        os.chmod(export, 0o600)
    before = snapshot(state)
    retained = state+'-original'
    replacement = state+'-replacement'
    observations = {}
    def during_prompt():
        if scenario in ['unrelated-add', 'unrelated-retire', 'same-retirement']:
            if scenario == 'unrelated-add': setup(['peer', 'add', 'newpeer', '--json'])
            else: setup(['peer', 'remove', 'phone' if scenario == 'same-retirement' else 'sidecar', '--yes', '--json'])
            if scenario == 'same-retirement':
                # Retry cleanup without another state save/revision.
                with open(export, 'wb') as f: f.write(b'NONSECRET retry export')
                os.chmod(export, 0o600)
            observations['concurrent'] = snapshot(state)
            return
        if scenario in ['cancel', 'eof', 'already-retired']: return
        if scenario == 'unrelated-network':
            setup(['init', '--tier', 'solo', '--json'], replacement)
            setup(['peer', 'add', 'phone', '--json'], replacement)
            setup(['render', 'peer', 'phone', '--endpoint', endpoint, '--json'], replacement)
        else:
            shutil.copytree(state, replacement)
            replacement_record = copy.deepcopy(active_record)
            if scenario == 'peer-key':
                donor = state+'-donor'
                setup(['init', '--tier', 'solo', '--json'], donor)
                setup(['peer', 'add', 'phone', '--json'], donor)
                replacement_record['network']['peers'][0]['key'] = json.load(open(os.path.join(donor, 'state.json')))['network']['peers'][0]['key']
            if scenario == 'peer-lease':
                peers = replacement_record['network']['peers']
                peers[0]['address'], peers[1]['address'] = peers[1]['address'], peers[0]['address']
            if scenario != 'identical-backup':
                with open(os.path.join(replacement, 'state.json'), 'w') as f: json.dump(replacement_record, f)
        observations['replacement'] = snapshot(replacement)
        os.rename(state, retained)
        os.rename(replacement, state)
    answer = b'n\n' if scenario == 'cancel' else b'\x04' if scenario == 'eof' else b'yes\n'
    code, out, err = run(['peer', 'remove', 'phone'], b'Retire this peer?', answer, during_prompt)
    if scenario in ['unrelated-network', 'peer-key', 'peer-lease', 'restored-active']:
        assert code == 2 and b'fresh confirmation' in err, 'changed selection was confirmed'
        assert snapshot(retained) == before, 'original root changed while prompting'
        assert snapshot(state) == observations['replacement'], 'replacement root changed after refusal'
    elif scenario in ['cancel', 'eof']:
        assert code == 2 and b'canceled' in err, 'canceled prompt accepted'
        assert snapshot(state) == before, 'canceled removal committed'
    else:
        assert code == 0 and not err, 'unchanged selection failed confirmation'
        record = json.load(open(statefile))['network']
        assert not os.path.exists(export), 'confirmed export cleanup missing'
        names = [p['name'] for p in record['peers']]
        assert 'phone' not in names and sum(p['name'] == 'phone' for p in record['retired']) == 1, 'selection not retired exactly once'
        expected = ['sidecar', 'newpeer'] if scenario == 'unrelated-add' else [] if scenario == 'unrelated-retire' else ['sidecar']
        assert names == expected, 'unrelated concurrent peer change lost'
        if scenario == 'same-retirement':
            after = snapshot(state)
            assert after['state.json'] == observations['concurrent']['state.json'], 'concurrent retirement retry saved another revision'
        if scenario == 'already-retired': assert snapshot(state)['state.json'] == before['state.json'], 'retired cleanup saved another revision'
        if scenario == 'identical-backup': assert snapshot(retained) == before, 'original backup changed'
state = main_state

# Each umask is confined to a separate subprocess, never the Go process.
fixture = json.load(open(fixture_file))['parity_defaults']
keyfile = state + '-public-key'
with open(keyfile, 'w') as key:
    key.write(fixture['ssh_public_key'])
ownerfile = keyfile + '-owner'
with open(ownerfile, 'w') as key: key.write(fixture['owner_ssh_public_key'])
for mask in [0o0000, 0o0200, 0o0400, 0o0700, 0o0777]:
    isolated = state + '-mask-' + oct(mask)
    def cli(args, child_mask):
        result = subprocess.run([binary, '--state-dir', isolated, '--non-interactive'] + args,
            capture_output=True, timeout=2, preexec_fn=lambda: os.umask(child_mask))
        assert result.returncode == 0 and not result.stderr, 'umask command failed'
        return json.loads(result.stdout)
    cli(['init', '--tier', 'solo', '--json'], mask)
    cli(['init', '--json'], 0o0077)
    flags = ['infra', 'prepare', '--iac', 'terraform', '--name', fixture['name'], '--ssh-public-key-file', keyfile, '--owner-ssh-public-key-file', ownerfile, '--admin-cidr', fixture['admin_cidrs'][0], '--json']
    cli(flags, mask)
    cli(flags, 0o0077)
    for rel, mode in [('', 0o700), ('.lock', 0o600), ('state.json', 0o600), ('iac', 0o700), ('iac/inputs.tfvars.json', 0o600)]:
        assert os.stat(os.path.join(isolated, rel)).st_mode & 0o7777 == mode
state += '-interactive'
code, out, err = run(['init'], b'Who will use this network?', b'2\n')
assert code == 0 and b'Family is planned' in out and not err
state += '-default'
code, out, err = run(['init'], b'Who will use this network?', b'\n')
assert code == 0 and b'solo (terraform)' in out
`, binary, filepath.Join(base, "state"), filepath.Join("..", "..", "infra", "digitalocean", "testdata", "input-cases.json"))
	if output, err := probe.CombinedOutput(); err != nil {
		t.Fatalf("PTY regression failed: %v: %s", err, output)
	}

	fifo := filepath.Join(base, "public-fifo")
	if err := unix.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{fifo, base, os.DevNull} {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		var out, diagnostics bytes.Buffer
		stateDir := filepath.Join(base, "must-not-exist")
		cmd := exec.CommandContext(ctx, binary, "--state-dir", stateDir, "infra", "validate", "--inputs-file", input, "--json")
		cmd.Stdout, cmd.Stderr = &out, &diagnostics
		err := cmd.Run()
		cancel()
		var failure struct{ Error string }
		if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 2 || err == nil ||
			out.Len() != 0 || json.Unmarshal(diagnostics.Bytes(), &failure) != nil ||
			failure.Error != "unable to read regular public IaC input file" || strings.Contains(diagnostics.String(), input) {
			t.Fatal("nonregular public input did not fail promptly with sanitized JSON")
		}
		if _, err := os.Stat(stateDir); !os.IsNotExist(err) {
			t.Fatal("public input rejection created state")
		}
	}
	for _, input := range []string{fifo, base, os.DevNull} {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		var out, diag bytes.Buffer
		cmd := exec.CommandContext(ctx, binary, "--state-dir", filepath.Join(base, "state"), "infra", "prepare", "--iac", "terraform", "--ssh-public-key-file", input, "--json")
		cmd.Stdout, cmd.Stderr = &out, &diag
		err := cmd.Run()
		cancel()
		var failure struct{ Error string }
		if err == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 1 || out.Len() != 0 || json.Unmarshal(diag.Bytes(), &failure) != nil || failure.Error != "Unable to read SSH public key file." {
			t.Fatal("public key rejection stalled or exposed input")
		}
	}

}

func TestExecutableUnsearchableStateAncestor(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires ordinary user permissions")
	}
	base := physicalTempDir(t)
	binary := filepath.Join(base, "latchlane")
	if output, err := exec.Command("go", "build", "-o", binary, "../../cmd/latchlane").CombinedOutput(); err != nil {
		t.Fatalf("build executable: %v: %s", err, output)
	}
	blocked := filepath.Join(base, "blocked")
	if err := os.Mkdir(blocked, 0700); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(blocked, 0700) }()
	if err := os.Chmod(blocked, 0000); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(binary, "--state-dir", filepath.Join(blocked, "state"), "--non-interactive", "init", "--tier", "solo", "--json")
	var out, diag bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &diag
	err := cmd.Run()
	var failure struct {
		Error string `json:"error"`
	}
	if err == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 1 || out.Len() != 0 || json.Unmarshal(diag.Bytes(), &failure) != nil || failure.Error != "Operation failed. Check state permissions and use peer list to confirm the current revision before retrying." {
		t.Fatal("permission failure did not produce sanitized operational exit 1")
	}
	if err := os.Chmod(blocked, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(blocked, "state")); !os.IsNotExist(err) {
		t.Fatal("permission failure created state")
	}
}
