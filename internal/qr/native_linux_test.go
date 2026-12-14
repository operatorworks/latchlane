package qr

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestNativeReaderFailurePTY(t *testing.T) {
	if os.Getenv("LATCHLANE_TEST_READER_FAILURE") == "1" {
		err := Display([]byte("NONSECRET"))
		if errors.Is(err, ErrTerminalIO) {
			os.Exit(1)
		}
		if err != nil {
			os.Exit(20)
		}
		os.Exit(0)
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	strace, err := exec.LookPath("strace")
	if err != nil {
		t.Skip("strace required for native terminal fault injection")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	probe := exec.CommandContext(ctx, python, "-c", `
import fcntl, os, pty, struct, subprocess, sys, termios, time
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
    env = dict(os.environ, TERM='xterm-256color', LATCHLANE_TEST_READER_FAILURE='1')
    args = [sys.argv[2], '-f', '-qq', '-o', os.devnull, '-e', 'trace='+call, '-e', 'inject='+call+':'+fault+':when=1']
    if call == 'read': args += ['-P', '/dev/tty']
    args += [sys.argv[1], '-test.run=^TestNativeReaderFailurePTY$']
    child = subprocess.Popen(args, stdin=slave, stdout=slave, stderr=slave, env=env,
        start_new_session=True, preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0))
    try:
        if call == 'read':
            deadline = time.monotonic()+2
            while termios.tcgetattr(slave) == saved:
                assert child.poll() is None and time.monotonic() < deadline, 'raw mode missing'
                time.sleep(.005)
            os.write(master, b'x')
        # Never drain either the working-output or full-output terminal before
        # checking status and exact restoration; only public assertions escape.
        assert child.wait(timeout=3) == 1, 'native '+call+' failure status incorrect'
        assert termios.tcgetattr(slave) == saved, 'native failure leaked raw mode'
    finally:
        if child.poll() is None: child.kill()
        child.wait()
        os.close(master)
        os.close(slave)
`, os.Args[0], strace)
	if output, err := probe.CombinedOutput(); err != nil {
		t.Fatalf("native reader PTY: %v: %s", err, output)
	}
}
