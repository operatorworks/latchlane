package cli

import (
	"context"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestExecutableQuietTerminalFailure(t *testing.T) {
	strace, err := exec.LookPath("strace")
	if err != nil {
		t.Skip("strace required for native terminal fault injection")
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	base := physicalTempDir(t)
	binary := filepath.Join(base, "latchlane")
	if output, err := exec.Command("go", "build", "-o", binary, "../../cmd/latchlane").CombinedOutput(); err != nil {
		t.Fatalf("build executable: %v: %s", err, output)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	probe := exec.CommandContext(ctx, python, "-c", `
import fcntl, ipaddress, json, os, pty, struct, subprocess, sys, termios, time
binary, state, strace = sys.argv[1:]
prefix = [binary, '--state-dir', state]
def setup(args):
    result = subprocess.run(prefix+['--non-interactive']+args, capture_output=True, timeout=2)
    assert result.returncode == 0, 'fixture command failed'
    return json.loads(result.stdout)
network = setup(['init', '--tier', 'solo', '--json'])
setup(['peer', 'add', 'phone', '--json'])
endpoint = str(ipaddress.ip_network(network['overlay_cidr']).broadcast_address+1)+':51820'
for call, fault in [('ppoll', 'error=EIO'), ('read', 'error=EIO'), ('read', 'retval=0')]:
  for full in [False, True]:
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 80, 120, 0, 0))
    saved = termios.tcgetattr(slave)
    if full:
        filler = os.open(os.ttyname(slave), os.O_WRONLY|os.O_NOCTTY|os.O_NONBLOCK)
        try:
            for chunk in [b'X'*4096, b'X']:
                while True:
                    try: os.write(filler, chunk)
                    except BlockingIOError: break
        finally: os.close(filler)
    args = [strace, '-f', '-qq', '-o', os.devnull, '-e', 'trace='+call, '-e', 'inject='+call+':'+fault+':when=1']
    if call == 'read': args += ['-P', '/dev/tty']
    args += prefix+['peer', 'qr', 'phone', '--endpoint', endpoint]
    child = subprocess.Popen(args, stdin=slave, stdout=slave, stderr=slave, env=dict(os.environ, TERM='xterm-256color'),
        start_new_session=True, preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0))
    try:
        if call == 'read':
            deadline = time.monotonic()+2
            while termios.tcgetattr(slave) == saved:
                assert child.poll() is None and time.monotonic() < deadline, 'raw mode missing'
                time.sleep(.005)
            os.write(master, b'x')
        assert child.wait(timeout=3) == 1, 'CLI native '+call+' failure status incorrect'
        assert termios.tcgetattr(slave) == saved, 'CLI native failure leaked raw mode'
        os.set_blocking(master, False)
        data = bytearray()
        while True:
            try: data.extend(os.read(master, 65536))
            except BlockingIOError: break
        # No alternate-screen confirmation is sent, so private pixels cannot
        # reach this terminal or its in-memory assertion buffer.
        assert '▀'.encode() not in data, 'unconfirmed terminal received pixels'
        assert b'Unable' not in data and b'Operation failed' not in data, 'CLI printed a blocking diagnostic'
    finally:
        if child.poll() is None: child.kill()
        child.wait()
        os.close(master)
        os.close(slave)
`, binary, filepath.Join(base, "state"), strace)
	if output, err := probe.CombinedOutput(); err != nil {
		t.Fatalf("quiet CLI terminal failure: %v: %s", err, output)
	}
}

func TestExecutableConfirmationTimeout(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	base := physicalTempDir(t)
	binary := filepath.Join(base, "latchlane")
	if output, err := exec.Command("go", "build", "-o", binary, "../../cmd/latchlane").CombinedOutput(); err != nil {
		t.Fatalf("build executable: %v: %s", err, output)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	probe := exec.CommandContext(ctx, python, "-c", `
import fcntl, ipaddress, json, os, pty, select, struct, subprocess, sys, termios, time
binary, state = sys.argv[1:]
prefix = [binary, '--state-dir', state]
env = dict(os.environ, TERM='xterm-256color')
env.pop('CI', None)
def setup(args):
    result = subprocess.run(prefix+['--non-interactive']+args, capture_output=True, env=env, timeout=2)
    assert result.returncode == 0, 'fixture command failed'
    return json.loads(result.stdout)
network = setup(['init', '--tier', 'solo', '--json'])
setup(['peer', 'add', 'phone', '--json'])
endpoint = str(ipaddress.ip_network(network['overlay_cidr']).broadcast_address+1)+':51820'
for phase in ['before-entry', 'after-query', 'usable']:
    stopped = phase != 'usable'
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 100, 160, 0, 0))
    saved = termios.tcgetattr(slave)
    if phase == 'before-entry': termios.tcflow(slave, termios.TCOOFF)
    start = time.monotonic()
    child = subprocess.Popen(prefix+['peer', 'qr', 'phone', '--endpoint', endpoint],
        stdin=slave, stdout=slave, stderr=slave, env=env, start_new_session=True,
        preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0))
    try:
        observed = bytearray()
        deadline = time.monotonic()+3
        if phase == 'before-entry':
            while termios.tcgetattr(slave) == saved:
                assert child.poll() is None and time.monotonic() < deadline, 'raw mode missing'
                time.sleep(.005)
        else:
            while b'\x1b[?1049$p' not in observed:
                assert child.poll() is None and time.monotonic() < deadline, 'confirmation query missing'
                if select.select([master], [], [], .05)[0]: observed.extend(os.read(master, 4096))
            assert termios.tcgetattr(slave) != saved, 'raw mode missing'
            if stopped: termios.tcflow(slave, termios.TCOOFF)
        # Withhold confirmation. Verify exit and exact restoration before
        # restarting flow or draining any output; never log terminal bytes.
        assert child.wait(timeout=2) == 1, 'confirmation timeout must exit 1'
        assert time.monotonic()-start < 1.5, 'confirmation timeout exit was not bounded'
        assert termios.tcgetattr(slave) == saved, 'confirmation timeout leaked raw mode'
        if stopped: termios.tcflow(slave, termios.TCOON)
        os.set_blocking(master, False)
        while select.select([master], [], [], 0)[0]: observed.extend(os.read(master, 65536))
        assert '▀'.encode() not in observed, 'unconfirmed terminal received pixels'
        if phase == 'before-entry': assert b'\x1b[?1049$p' not in observed, 'stopped entry emitted query'
        diagnostic = b'Unable to display QR' in observed
        assert diagnostic == (not stopped), 'timeout diagnostic did not respect output availability'
    finally:
        if child.poll() is None: child.kill()
        child.wait()
        os.close(master)
        os.close(slave)
`, binary, filepath.Join(base, "state"))
	if output, err := probe.CombinedOutput(); err != nil {
		t.Fatalf("CLI confirmation timeout: %v: %s", err, output)
	}
}
