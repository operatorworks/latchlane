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
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	probe := exec.CommandContext(ctx, python, "-c", `
import errno, fcntl, ipaddress, json, os, pty, selectors, subprocess, sys, termios, time
binary, state, fixture_file = sys.argv[1:]
env = dict(os.environ)
env.pop('CI', None)
env['TERM'] = 'xterm-256color'
def run(args, prompt=None, answer=None):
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
                if prompt == b'Retire this peer?':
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

# Each umask is confined to a separate subprocess, never the Go process.
fixture = json.load(open(fixture_file))['parity_defaults']
keyfile = state + '-public-key'
with open(keyfile, 'w') as key:
    key.write(fixture['ssh_public_key'])
for mask in [0o0000, 0o0200, 0o0400, 0o0700, 0o0777]:
    isolated = state + '-mask-' + oct(mask)
    def cli(args, child_mask):
        result = subprocess.run([binary, '--state-dir', isolated, '--non-interactive'] + args,
            capture_output=True, timeout=2, preexec_fn=lambda: os.umask(child_mask))
        assert result.returncode == 0 and not result.stderr, 'umask command failed'
        return json.loads(result.stdout)
    cli(['init', '--tier', 'solo', '--json'], mask)
    cli(['init', '--json'], 0o0077)
    flags = ['infra', 'prepare', '--iac', 'terraform', '--name', fixture['name'], '--ssh-public-key-file', keyfile, '--admin-cidr', fixture['admin_cidrs'][0], '--json']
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
