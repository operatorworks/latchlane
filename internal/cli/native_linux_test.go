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
            query_started = time.monotonic()
            if phase == 'usable': time.sleep(.4)
            os.write(master, b'\x1b[?1049;2$y')
            while observed.count(b'\x1b[?1049$p') < 2:
                assert child.poll() is None and time.monotonic() < deadline, 'post-entry confirmation query missing'
                if select.select([master], [], [], .05)[0]: observed.extend(os.read(master, 4096))
            assert termios.tcgetattr(slave) != saved, 'raw mode missing'
            if stopped: termios.tcflow(slave, termios.TCOOFF)
        # Withhold confirmation. Verify exit and exact restoration before
        # restarting flow or draining any output; never log terminal bytes.
        if phase == 'usable':
            while termios.tcgetattr(slave) != saved:
                assert time.monotonic()-query_started < 1.05, 'queries received separate phase budgets'
                time.sleep(.005)
        assert child.wait(timeout=2) == 1, 'confirmation timeout must exit 1'
        assert time.monotonic()-start < 1.5, 'confirmation timeout exit was not bounded'
        assert termios.tcgetattr(slave) == saved, 'confirmation timeout leaked raw mode'
        if stopped: termios.tcflow(slave, termios.TCOON)
        os.set_blocking(master, False)
        while select.select([master], [], [], 0)[0]: observed.extend(os.read(master, 65536))
        assert '▀'.encode() not in observed, 'unconfirmed terminal received pixels'
        if phase == 'before-entry': assert b'\x1b[?1049$p' not in observed, 'stopped entry emitted query'
        diagnostic = b'Unable to display QR' in observed
        assert not diagnostic, 'confirmation timeout printed a blocking diagnostic'
    finally:
        if child.poll() is None: child.kill()
        child.wait()
        os.close(master)
        os.close(slave)
# Protocol model: DECSET 1049 clears alternate contents and DECRST selects normal.
# These owned PTYs exercise actual CLI bytes, not physical emulator behavior.
for initial in ['set', 'normal', 'stopped-close']:
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 100, 160, 0, 0))
    saved = termios.tcgetattr(slave)
    child = subprocess.Popen(prefix+['peer', 'qr', 'phone', '--endpoint', endpoint],
        stdin=slave, stdout=slave, stderr=slave, env=env, start_new_session=True,
        preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0))
    try:
        data = bytearray(); replies = 0; closed = False; deadline = time.monotonic()+3
        while child.poll() is None:
            assert time.monotonic() < deadline, 'mode control exceeded deadline'
            if select.select([master], [], [], .01)[0]: data.extend(os.read(master, 65536))
            while data.count(b'\x1b[?1049$p') > replies:
                assert '▀'.encode() not in data, 'QR appeared before valid confirmation'
                reply = b'1' if initial == 'set' or replies == 1 else b'2'
                os.write(master, b'\x1b[?1049;'+reply+b'$y'); replies += 1
            if not closed and b'Press Enter to close.' in data:
                if initial == 'stopped-close': termios.tcflow(slave, termios.TCOOFF)
                os.write(master, b'\r'); closed = True
        assert child.wait(timeout=1) == (0 if initial == 'normal' else 1), 'mode control status incorrect'
        assert termios.tcgetattr(slave) == saved, 'mode control leaked raw state'
        if initial == 'stopped-close': termios.tcflow(slave, termios.TCOON)
        while select.select([master], [], [], 0)[0]: data.extend(os.read(master, 65536))
        assert b'Unable' not in data and b'Operation failed' not in data, 'mode control printed a diagnostic'
        alternate = initial == 'set'; contents = 'existing nonsecret screen'
        if b'\x1b[?1049h' in data: alternate = True; contents = ''
        if b'\x1b[2J' in data: contents = ''
        if b'\x1b[?1049l' in data: alternate = False
        if initial == 'set':
            assert replies == 1 and data == b'\x1b[?1049$p', 'initial set refusal emitted extra bytes'
            assert alternate and contents == 'existing nonsecret screen', 'inherited buffer or mode changed'
        elif initial == 'stopped-close':
            assert replies == 2 and closed and alternate, 'stopped cleanup fixture did not fail exit write'
        else:
            assert replies == 2 and closed and not alternate, 'normal two-query lifecycle failed'
            assert b'\x1b[?1049h' in data and b'\x1b[?1049l' in data, 'normal lifecycle omitted entry or exit'
    finally:
        if child.poll() is None: child.kill()
        child.wait(); os.close(master); os.close(slave)
`, binary, filepath.Join(base, "state"))
	if output, err := probe.CombinedOutput(); err != nil {
		t.Fatalf("CLI confirmation timeout: %v: %s", err, output)
	}
}

// Attach only after raw setup and the query, so injected ioctl errors target
// restoration rather than preflight (Enter cancels before any entry).
// The child alone permits tracer attachment.
func TestExecutableInterruptedRestore(t *testing.T) {
	strace, err := exec.LookPath("strace")
	if err != nil {
		t.Skip("strace required for interrupted terminal restoration")
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal("python3 required for owned PTY")
	}
	base := physicalTempDir(t)
	binary := filepath.Join(base, "latchlane")
	if exec.Command("go", "build", "-o", binary, "../../cmd/latchlane").Run() != nil {
		t.Fatal("build executable")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	probe := exec.CommandContext(ctx, python, "-c", `
import ctypes, fcntl, ipaddress, json, os, pathlib, pty, select, shutil, struct, subprocess, sys, termios, time
exe = pathlib.Path(sys.argv[1])
os.umask(0o077)
base=pathlib.Path(sys.argv[2])/'fixture';base.mkdir(mode=0o700);base.chmod(0o700);env=dict(os.environ,TERM='xterm-256color');env.pop('CI',None)
def setup(*args):
 p=subprocess.run([str(exe),'--state-dir',str(base/'state'),'--non-interactive',*args],capture_output=True,env=env,timeout=5);assert p.returncode==0;return p.stdout
libc=ctypes.CDLL(None,use_errno=True)
def child_terminal():
 fcntl.ioctl(0,termios.TIOCSCTTY,0)
 if libc.prctl(0x59616d61,ctypes.c_ulong(-1),0,0,0)!=0:os._exit(93)
try:
 setup('init','--tier','solo','--json');setup('peer','add','phone','--json');info=json.loads(setup('peer','list','--json'));endpoint=str(ipaddress.ip_network(info['overlay_cidr']).broadcast_address+1)+':51820'
 for scenario in ['control','single-EINTR','persistent-EINTR']:
  master,slave=pty.openpty();fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack('HHHH',100,160,0,0));saved=termios.tcgetattr(slave);trace=pathlib.Path(sys.argv[2])/(scenario+'.trace');tracer=None
  child=subprocess.Popen([str(exe),'--state-dir',str(base/'state'),'peer','qr','phone','--endpoint',endpoint],stdin=slave,stdout=slave,stderr=subprocess.PIPE,env=env,start_new_session=True,preexec_fn=child_terminal)
  try:
   observed=bytearray();deadline=time.monotonic()+3
   while b'\x1b[?1049$p' not in observed:
    assert child.poll() is None and time.monotonic()<deadline
    if select.select([master],[],[],.025)[0]:observed.extend(os.read(master,65536))
   assert termios.tcgetattr(slave)!=saved and '▀'.encode() not in observed and b'\x1b[?1049h' not in observed
   if scenario!='control':
    when='1' if scenario=='single-EINTR' else '1+'
    # Keep each thread's syscall entry and result together despite other threads' signals.
    tracer=subprocess.Popen([sys.argv[3],'-ff','-qq','-o',str(trace),'-e','trace=ioctl','-e','inject=ioctl:error=EINTR:when='+when,'-p',str(child.pid)],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
    deadline=time.monotonic()+2
    while time.monotonic()<deadline and tracer.poll() is None:
     tasks=list(pathlib.Path('/proc/'+str(child.pid)+'/task').iterdir())
     if tasks and all(('TracerPid:\t'+str(tracer.pid)+'\n') in (t/'status').read_text() for t in tasks):break
     time.sleep(.005)
    else:raise AssertionError('owned CLI tracer failed to attach')
    time.sleep(.025)
   started=time.monotonic();os.write(master,b'\r');_,diag=child.communicate(timeout=2.5);elapsed=time.monotonic()-started
   if tracer:tracer.communicate(timeout=2)
   restored=termios.tcgetattr(slave)==saved;text='\n'.join(p.read_text() for p in trace.parent.glob(trace.name+'.*'));interrupted=sum('TCSETS' in line and 'EINTR' in line and 'INJECTED' in line for line in text.splitlines())
   assert not diag and elapsed<2
   if scenario=='control':assert child.returncode==0 and restored
   elif scenario=='single-EINTR':assert interrupted>=1 and (child.returncode,restored)==(0,True)
   else:assert interrupted>=1 and child.returncode==1
  finally:
   if child.poll() is None:child.kill()
   child.wait()
   if tracer and tracer.poll() is None:tracer.kill();tracer.wait()
   termios.tcsetattr(slave,termios.TCSANOW,saved);os.close(master);os.close(slave)
finally:shutil.rmtree(base)
`, binary, base, strace)
	if err := probe.Run(); err != nil {
		t.Fatalf("owned PTY interrupted restore regression failed: %v", err)
	}
}
