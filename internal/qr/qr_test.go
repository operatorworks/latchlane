package qr

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/color"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/makiuchi-d/gozxing"
	decoder "github.com/makiuchi-d/gozxing/qrcode"
	qrcode "github.com/skip2/go-qrcode"
)

func TestAlternateScreenCleanup(t *testing.T) {
	ctx := context.Background()
	var out bytes.Buffer
	if err := display(ctx, &out, func() (int, int, error) { return 30, 10, nil }, "enter", "exit", [][]bool{{true}}, confirmedInput()); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.String(), "\x1b[?1049$penter\x1b[?1049$p") || !strings.HasSuffix(out.String(), "\x1b[0m\x1b[2J\x1b[Hexit") {
		t.Fatal("alternate screen was not restored")
	}
	out.Reset()
	if err := display(ctx, &out, func() (int, int, error) { return 1, 1, nil }, "enter", "exit", [][]bool{{true}}, confirmedInput()); err == nil || errors.Is(err, ErrTerminalIO) || out.Len() != 0 {
		t.Fatal("unsafe fallback on undersized terminal")
	}
}

func TestInitialAlternateStateRefusal(t *testing.T) {
	for _, reply := range []string{"", "\x1b[?1049;1$y", "\x1b[?1049;3$y", "\x1b[?1049;4$y", "\x1b[?1049;0$y", "malformed$y"} {
		t.Run(reply, func(t *testing.T) {
			input := make(chan byte, 64)
			for _, b := range []byte(reply) {
				input <- b
			}
			var out bytes.Buffer
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			err := display(ctx, &out, func() (int, int, error) { return 120, 40, nil }, "enter", "exit", [][]bool{{true}}, input)
			if !errors.Is(err, ErrTerminalIO) || out.String() != "\x1b[?1049$p" {
				t.Fatal("initial state refusal must only query, fail quietly, and preserve inherited screen")
			}
		})
	}
}

func TestHalfBlockQRDecode(t *testing.T) {
	payload := strings.Repeat("nonsecret profile-sized QR fixture\n", 9)
	code, err := qrcode.New(payload, qrcode.Medium)
	if err != nil {
		t.Fatal(err)
	}
	bitmap := code.Bitmap()
	ctx := context.Background()
	var out bytes.Buffer
	if err := display(ctx, &out, func() (int, int, error) { return 120, 40, nil }, "enter", "exit", bitmap, confirmedInput()); err != nil {
		t.Fatal(err)
	}
	cells := regexp.MustCompile("\x1b\\[(30|97);(40|107)m▀")
	rows := strings.Split(out.String(), "\r\n")
	if len(rows) != (len(bitmap)+1)/2+1 {
		t.Fatal("incorrect displayed row count")
	}
	const scale = 8
	img := image.NewGray(image.Rect(0, 0, len(bitmap)*scale, 2*(len(rows)-1)*scale))
	for y, row := range rows[:len(rows)-1] {
		matches := cells.FindAllStringSubmatch(row, -1)
		if len(matches) != len(bitmap) {
			t.Fatal("incorrect displayed column count or missing explicit colors")
		}
		for x, match := range matches {
			for half, dark := range []bool{match[1] == "30", match[2] == "40"} {
				shade := color.Gray{Y: 255}
				if dark {
					shade.Y = 0
				}
				if (x < 4 || x >= len(bitmap)-4 || y*2+half < 4 || y*2+half >= len(bitmap)-4) && dark {
					t.Fatal("quiet zone or odd last row is not white")
				}
				for dy := range scale {
					for dx := range scale {
						img.SetGray(x*scale+dx, (y*2+half)*scale+dy, shade)
					}
				}
			}
		}
	}
	reconstructed, err := gozxing.NewBinaryBitmapFromImage(img)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decoder.NewQRCodeReader().Decode(reconstructed, map[gozxing.DecodeHintType]any{gozxing.DecodeHintType_PURE_BARCODE: true})
	if err != nil || decoded.GetText() != payload {
		t.Fatal("displayed cells did not decode to original payload")
	}
	width, height := len(bitmap), (len(bitmap)+1)/2+1
	for _, size := range [][2]int{{width, height}, {width - 1, height}, {width, height - 1}} {
		out.Reset()
		err := display(ctx, &out, func() (int, int, error) { return size[0], size[1], nil }, "enter", "exit", bitmap, confirmedInput())
		if size == [2]int{width, height} {
			if err != nil {
				t.Fatal("exact required cells did not fit")
			}
		} else if err == nil || out.Len() != 0 {
			t.Fatal("undersized display did not preserve PNG fallback")
		}
	}
}

func TestResizeCleanup(t *testing.T) {
	var out bytes.Buffer
	calls := 0
	size := func() (int, int, error) {
		calls++
		if calls == 1 {
			return 120, 40, nil
		}
		return 1, 1, nil
	}
	if err := display(context.Background(), &out, size, "enter", "exit", [][]bool{{true}}, confirmedReply()); err != nil || strings.Contains(out.String(), "▀") || !strings.HasSuffix(out.String(), "\x1b[0m\x1b[2J\x1b[Hexit") {
		t.Fatal("resize did not restore alternate screen")
	}
}

func confirmedInput() <-chan byte {
	input := make(chan byte, 32)
	for _, b := range []byte("\x1b[?1049;2$y\x1b[?1049;1$y\r") {
		input <- b
	}
	return input
}

func TestUnconfirmedScreenHasNoQRCells(t *testing.T) {
	for _, reply := range []string{"", "\x1b[?1049;0$y", "\x1b[?1049;2$y", "\x1b[?47;1$y", "malformed$y"} {
		t.Run(reply, func(t *testing.T) {
			input := make(chan byte, 64)
			for _, b := range []byte("\x1b[?1049;2$y" + reply) {
				input <- b
			}
			var out bytes.Buffer
			err := display(context.Background(), &out, func() (int, int, error) { return 120, 40, nil }, "enter", "exit", [][]bool{{true}}, input)
			if !errors.Is(err, ErrTerminalIO) || out.String() != "\x1b[?1049$penter\x1b[?1049$pexit" {
				t.Fatal("unconfirmed terminal received private cells or destructive clearing")
			}
		})
	}
}

func TestCloseBeforeConfirmationHasNoQRCells(t *testing.T) {
	for _, key := range []byte{'\r', '\n', 3} {
		input := make(chan byte, 1)
		input <- key
		var out bytes.Buffer
		err := display(context.Background(), &out, func() (int, int, error) { return 120, 40, nil }, "enter", "exit", [][]bool{{true}}, input)
		if err != nil || out.String() != "\x1b[?1049$p" {
			t.Fatal("close before confirmation was not quiet or cleared the ordinary screen")
		}
	}
}

func TestCanceledBeforeEntryPreservesScreen(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var out bytes.Buffer
	if err := display(ctx, &out, func() (int, int, error) { return 120, 40, nil }, "enter", "exit", [][]bool{{true}}, confirmedReply()); err != nil || out.Len() != 0 {
		t.Fatal("prior cancellation modified terminal or failed noisily")
	}
}

func confirmedReply() <-chan byte {
	input := make(chan byte, 32)
	for _, b := range []byte("\x1b[?1049;2$y\x1b[?1049;1$y") {
		input <- b
	}
	return input
}

func TestDisplayPTY(t *testing.T) {
	if os.Getenv("LATCHLANE_TEST_QR_DISPLAY") == "1" {
		if err := Display([]byte("NONSECRET")); err != nil {
			os.Exit(12)
		}
		os.Exit(0)
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	probe := exec.CommandContext(ctx, python, "-c", `
import errno, fcntl, os, pty, select, signal, struct, subprocess, sys, termios, time
for action in ['initial-set', 'initial-permanent-set', 'initial-timeout', 'timeout', 'negative', 'malformed', 'terminator', 'close-query', 'interrupt-query', 'resize-query', 'resize-display', 'grow', 'still-fit', 'hold', 'enter', 'INT', 'TERM', 'HUP', 'QUIT', 'TSTP']:
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 80, 120, 0, 0))
    saved = termios.tcgetattr(slave)
    env = dict(os.environ, TERM='xterm-256color', LATCHLANE_TEST_QR_DISPLAY='1')
    child = subprocess.Popen([sys.argv[1], '-test.run=^TestDisplayPTY$'], stdin=slave, stdout=slave, stderr=slave, env=env,
        start_new_session=True, preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0))
    data = bytearray()
    initial_replied = False
    triggered = False
    close_triggered = False
    deadline = time.monotonic()+3
    try:
        while child.poll() is None:
            assert time.monotonic() < deadline, 'Display did not cancel within deadline'
            ready, _, _ = select.select([master], [], [], .05)
            if ready:
                data.extend(os.read(master, 65536))
            if not initial_replied and data.count(b'\x1b[?1049$p') == 1:
                initial_replied = True
                if action.startswith('initial-'):
                    triggered = True
                    if action != 'initial-timeout':
                        os.write(master, b'\x1b[?1049;'+(b'1' if action == 'initial-set' else b'3')+b'$y')
                else: os.write(master, b'\x1b[?1049;2$y')
            if not triggered and data.count(b'\x1b[?1049$p') == 2:
                triggered = True
                if action in ['resize-display', 'grow', 'still-fit', 'hold', 'enter']:
                    os.write(master, b'\x1b[?1049;1$y')
                elif action == 'negative':
                    os.write(master, b'\x1b[?1049;0$y')
                elif action == 'malformed':
                    os.write(master, b'malformed$y')
                elif action == 'terminator':
                    os.write(master, b'\x1b[?1049;0$y\x1b[?1049;1$y')
                elif action == 'close-query':
                    os.write(master, b'\r')
                elif action == 'interrupt-query':
                    os.write(master, b'\x03')
                elif action == 'resize-query':
                    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 1, 1, 0, 0))
                    child.send_signal(signal.SIGWINCH)
                elif action != 'timeout':
                    child.send_signal(getattr(signal, 'SIG'+action))
            if triggered and not close_triggered and b'Press Enter to close.' in data:
                close_triggered = True
                if action == 'enter': os.write(master, b'\r')
                elif action == 'hold':
                    time.sleep(1.1)
                    assert child.poll() is None and termios.tcgetattr(slave) != saved, 'confirmation deadline closed active display'
                    os.write(master, b'\r')
                elif action in ['grow', 'still-fit']:
                    rows, cols = (100, 160) if action == 'grow' else (60, 100)
                    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', rows, cols, 0, 0))
                    child.send_signal(signal.SIGWINCH)
                    time.sleep(.15)
                    assert child.poll() is None, 'fitting resize cancelled the display'
                    os.write(master, b'\r')
                elif action == 'resize-display':
                    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 1, 1, 0, 0))
                    child.send_signal(signal.SIGWINCH)
        failure = action.startswith('initial-') or action in ['timeout', 'negative', 'malformed', 'terminator']
        assert child.wait(timeout=1) == (12 if failure else 0) and triggered
        assert termios.tcgetattr(slave) == saved, 'terminal raw mode leaked'
        while select.select([master], [], [], 0)[0]: data.extend(os.read(master, 65536))
        if action.startswith('initial-'):
            assert data == b'\x1b[?1049$p', 'initial refusal modified inherited buffer or mode'
        else:
            assert data.count(b'\x1b[?1049$p') == 2, 'post-entry coverage did not reach second query'
        if action not in ['resize-display', 'grow', 'still-fit', 'hold', 'enter']:
            assert '▀'.encode() not in data, 'unconfirmed terminal received QR pixels'
    finally:
        if child.poll() is None: child.kill()
        child.wait()
        os.close(master)
        os.close(slave)
`, os.Args[0])
	if output, err := probe.CombinedOutput(); err != nil {
		t.Fatalf("Display PTY regression: %v: %s", err, output)
	}
}

func TestDisplayBackpressurePTY(t *testing.T) {
	if os.Getenv("LATCHLANE_TEST_QR_BACKPRESSURE") == "1" {
		// Never print test-runner output or diagnostics into a full terminal.
		if err := Display([]byte(strings.Repeat("NONSECRET", 67)[:600])); err != nil {
			os.Exit(12)
		}
		os.Exit(0)
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	probe := exec.CommandContext(ctx, python, "-c", `
import fcntl, os, pty, select, signal, struct, subprocess, sys, termios, time
for phase in ['query', 'draw']:
  for action in ['TERM', 'ctrl-c', 'enter', 'newline', 'shrink', 'grow', 'still-fit', 'excess-input']:
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 100, 160, 0, 0))
    saved = termios.tcgetattr(slave)
    if phase == 'query':
        # Prefill output before startup to exercise query backpressure.
        filler = os.open(os.ttyname(slave), os.O_WRONLY | os.O_NOCTTY | os.O_NONBLOCK)
        try:
            for chunk in [b'X'*4096, b'X']:
                while True:
                    try: os.write(filler, chunk)
                    except BlockingIOError: break
        finally: os.close(filler)
        if action == 'excess-input':
            # PTY queues can advance after prefill. Stop output so the initial
            # write stays blocked, keeping confirmation from draining input.
            termios.tcflow(slave, termios.TCOOFF)
    env = dict(os.environ, TERM='xterm-256color', LATCHLANE_TEST_QR_BACKPRESSURE='1')
    child = subprocess.Popen([sys.argv[1], '-test.run=^TestDisplayBackpressurePTY$'], stdin=slave, stdout=slave, stderr=slave, env=env,
        start_new_session=True, preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0))
    try:
        deadline = time.monotonic()+3
        data = bytearray()
        if phase == 'draw':
            for stage, reply in [(1, b'\x1b[?1049;2$y'), (2, b'\x1b[?1049;1$y')]:
              while data.count(b'\x1b[?1049$p') < stage:
                assert time.monotonic() < deadline, 'missing terminal query'
                if select.select([master], [], [], .05)[0]: data.extend(os.read(master, 4096))
              os.write(master, reply)
        else:
            while termios.tcgetattr(slave) == saved:
                assert child.poll() is None and time.monotonic() < deadline, 'raw mode not entered'
                time.sleep(.01)
        raw_observed = time.monotonic()
        time.sleep(.15)
        assert child.poll() is None, 'display exited before cancellation'
        assert termios.tcgetattr(slave) != saved, 'display never entered raw mode'
        if action in ['grow', 'still-fit']:
            rows, cols = (120, 180) if action == 'grow' else (90, 150)
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', rows, cols, 0, 0))
            child.send_signal(signal.SIGWINCH)
            time.sleep(.15)
            assert child.poll() is None and termios.tcgetattr(slave) != saved, 'fitting resize cancelled display'
        if phase == 'draw': termios.tcflow(slave, termios.TCOOFF)
        if action == 'TERM': child.send_signal(signal.SIGTERM)
        elif action == 'shrink':
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 1, 1, 0, 0))
            child.send_signal(signal.SIGWINCH)
        elif action == 'excess-input': os.write(master, b'x'*1024)
        else: os.write(master, {'ctrl-c': b'\x03', 'newline': b'\n'}.get(action, b'\r'))
        if phase == 'query' and action == 'excess-input':
            # Distinguish real overflow from a handshake timeout (both errors
            # exit 12). Raw restoration must precede the 750 ms phase budget,
            # independently of the race runtime's process-exit delay.
            while termios.tcgetattr(slave) != saved:
                assert time.monotonic() < raw_observed+.65, 'excess input reached phase timeout instead of overflow'
                time.sleep(.005)
        # Absolutely no reads until both bounded exit and termios restoration pass.
        assert child.wait(timeout=2) == (12 if phase == 'draw' or action == 'excess-input' else 0), f'incorrect cancellation or overflow status: {phase}/{action}'
        assert termios.tcgetattr(slave) == saved, 'terminal raw mode leaked under backpressure'
        if phase == 'query':
            os.set_blocking(master, False)
            while select.select([master], [], [], 0)[0]: data.extend(os.read(master, 65536))
            assert '▀'.encode() not in data, 'unconfirmed terminal received QR pixels'
            assert b'\x1b[2J' not in data and b'\x1b[3J' not in data, 'ordinary screen cleared'
    finally:
        if phase == 'draw' or action == 'excess-input': termios.tcflow(slave, termios.TCOON)
        if child.poll() is None: child.kill()
        child.wait()
        os.close(master)
        os.close(slave)
`, os.Args[0])
	if output, err := probe.CombinedOutput(); err != nil {
		t.Fatalf("backpressure PTY regression: %v: %s", err, output)
	}
}

func TestDisplaySizeFailure(t *testing.T) {
	for _, failAt := range []int{1, 2} {
		var out bytes.Buffer
		calls := 0
		size := func() (int, int, error) {
			calls++
			if calls == failAt {
				return 0, 0, syscall.EIO
			}
			return 120, 40, nil
		}
		err := display(context.Background(), &out, size, "enter", "exit", [][]bool{{true}}, confirmedReply())
		if !errors.Is(err, ErrTerminalIO) || !errors.Is(err, syscall.EIO) || strings.Contains(out.String(), "▀") {
			t.Fatal("size I/O failure lost operational classification or drew QR")
		}
		if failAt == 1 && out.Len() != 0 {
			t.Fatal("initial size failure entered alternate screen")
		}
		if failAt == 2 && !strings.HasSuffix(out.String(), "\x1b[0m\x1b[2J\x1b[Hexit") {
			t.Fatal("post-confirmation size failure omitted cleanup")
		}
	}
}

// cancelOnCleanupWriter models input arriving only after the phase has returned.
type cancelOnCleanupWriter struct {
	bytes.Buffer
	cancel context.CancelFunc
}

func (w *cancelOnCleanupWriter) WriteString(s string) (int, error) {
	return w.Write([]byte(s))
}

func (w *cancelOnCleanupWriter) Write(p []byte) (int, error) {
	if string(p) == "exit" {
		w.cancel()
	}
	return w.Buffer.Write(p)
}

func TestCompletedConfirmationTimeoutSurvivesCleanupCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	out := &cancelOnCleanupWriter{cancel: cancel}
	input := make(chan byte, 32)
	for _, b := range []byte("\x1b[?1049;2$y") {
		input <- b
	}
	err := display(ctx, out, func() (int, int, error) { return 120, 40, nil }, "enter", "exit", [][]bool{{true}}, input)
	t.Logf("error_nil=%v deadline_cause=%v terminal_fault=%v", err == nil, errors.Is(err, context.DeadlineExceeded), errors.Is(err, ErrTerminalIO))
	if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, ErrTerminalIO) {
		t.Fatal("completed confirmation timeout lost its deadline or terminal classification")
	}
	if ctx.Err() == nil || strings.Contains(out.String(), "▀") || strings.Contains(out.String(), "\x1b[2J") || !strings.HasSuffix(out.String(), "exit") {
		t.Fatal("cleanup cancellation fixture or unconfirmed-screen protection failed")
	}
}

// Cancellation happens after rendering, before the independent cleanup write.
type canceledCleanupWriter struct {
	cancel  context.CancelFunc
	failure error
	cleanup string
}

func (w *canceledCleanupWriter) Write(p []byte) (int, error) {
	if strings.Contains(string(p), "Press Enter to close.") {
		w.cancel()
	}
	if strings.HasSuffix(string(p), "exit") {
		w.cleanup = string(p)
		if w.failure != nil {
			return 0, w.failure
		}
	}
	return len(p), nil
}

func TestCanceledDisplayCleanup(t *testing.T) {
	for _, tc := range []struct {
		name    string
		failure error
	}{
		{"healthy", nil},
		{"deadline", context.DeadlineExceeded},
		{"io", syscall.EIO},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			out := &canceledCleanupWriter{cancel: cancel, failure: tc.failure}
			err := display(ctx, out, func() (int, int, error) { return 120, 40, nil }, "enter", "exit", [][]bool{{true}}, confirmedReply())
			if ctx.Err() == nil || out.cleanup != "\x1b[0m\x1b[2J\x1b[Hexit" {
				t.Fatal("canceled display did not attempt required clear and exit")
			}
			if tc.failure == nil {
				if err != nil {
					t.Fatal("healthy cancellation failed")
				}
			} else if !errors.Is(err, ErrTerminalIO) || !errors.Is(err, tc.failure) {
				t.Fatal("cleanup failure lost operational marker or cause")
			}
		})
	}
}
