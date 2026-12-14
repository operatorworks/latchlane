package qr

import (
	"bytes"
	"context"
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
	if err := display(ctx, &out, func() (int, int, error) { return 30, 10, nil }, make(chan os.Signal), "enter", "exit", [][]bool{{true}}, confirmedInput()); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.String(), "enter") || !strings.HasSuffix(out.String(), "\x1b[0m\x1b[2J\x1b[Hexit") {
		t.Fatal("alternate screen was not restored")
	}
	out.Reset()
	if err := display(ctx, &out, func() (int, int, error) { return 1, 1, nil }, nil, "enter", "exit", [][]bool{{true}}, confirmedInput()); err == nil || out.Len() != 0 {
		t.Fatal("unsafe fallback on undersized terminal")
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
	if err := display(ctx, &out, func() (int, int, error) { return 120, 40, nil }, nil, "enter", "exit", bitmap, confirmedInput()); err != nil {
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
		err := display(ctx, &out, func() (int, int, error) { return size[0], size[1], nil }, nil, "enter", "exit", bitmap, confirmedInput())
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
	events := make(chan os.Signal, 1)
	events <- syscall.SIGWINCH
	calls := 0
	size := func() (int, int, error) {
		calls++
		if calls == 1 {
			return 120, 40, nil
		}
		return 1, 1, nil
	}
	if err := display(context.Background(), &out, size, events, "enter", "exit", [][]bool{{true}}, confirmedReply()); err == nil || !strings.HasSuffix(out.String(), "\x1b[0m\x1b[2J\x1b[Hexit") {
		t.Fatal("resize did not restore alternate screen")
	}
}

func confirmedInput() <-chan byte {
	input := make(chan byte, 32)
	for _, b := range []byte("\x1b[?1049;1$y\r") {
		input <- b
	}
	return input
}

func TestUnconfirmedScreenHasNoQRCells(t *testing.T) {
	for _, reply := range []string{"", "\x1b[?1049;0$y", "\x1b[?1049;2$y", "\x1b[?47;1$y", "malformed$y"} {
		t.Run(reply, func(t *testing.T) {
			input := make(chan byte, 64)
			for _, b := range []byte(reply) {
				input <- b
			}
			var out bytes.Buffer
			err := display(context.Background(), &out, func() (int, int, error) { return 120, 40, nil }, nil, "enter", "exit", [][]bool{{true}}, input)
			if err == nil || strings.Contains(out.String(), "▀") || strings.Contains(out.String(), "\x1b[2J") || strings.Contains(out.String(), "\x1b[3J") {
				t.Fatal("unconfirmed terminal received private cells or destructive clearing")
			}
		})
	}
}

func confirmedReply() <-chan byte {
	input := make(chan byte, 32)
	for _, b := range []byte("\x1b[?1049;1$y") {
		input <- b
	}
	return input
}

func TestDisplayPTY(t *testing.T) {
	if os.Getenv("LATCHLANE_TEST_QR_DISPLAY") == "1" {
		_ = Display([]byte("NONSECRET"))
		return
	}
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	probe := exec.CommandContext(ctx, python, "-c", `
import errno, fcntl, os, pty, select, signal, struct, subprocess, sys, termios, time
for action in ['timeout', 'resize-query', 'resize-display', 'enter', 'INT', 'TERM', 'HUP', 'QUIT', 'TSTP']:
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 80, 120, 0, 0))
    saved = termios.tcgetattr(slave)
    env = dict(os.environ, TERM='xterm-256color', LATCHLANE_TEST_QR_DISPLAY='1')
    child = subprocess.Popen([sys.argv[1], '-test.run=^TestDisplayPTY$'], stdin=slave, stdout=slave, stderr=slave, env=env,
        start_new_session=True, preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0))
    data = bytearray()
    triggered = False
    deadline = time.monotonic()+3
    try:
        while child.poll() is None:
            assert time.monotonic() < deadline, 'Display did not cancel within deadline'
            ready, _, _ = select.select([master], [], [], .05)
            if ready:
                data.extend(os.read(master, 65536))
            if not triggered and b'\x1b[?1049$p' in data:
                triggered = True
                if action in ['resize-display', 'enter']:
                    os.write(master, b'\x1b[?1049;1$y')
                elif action == 'resize-query':
                    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 1, 1, 0, 0))
                    child.send_signal(signal.SIGWINCH)
                elif action != 'timeout':
                    child.send_signal(getattr(signal, 'SIG'+action))
            if triggered and b'Press Enter to close.' in data:
                if action == 'enter': os.write(master, b'\r')
                elif action == 'resize-display':
                    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 1, 1, 0, 0))
                    child.send_signal(signal.SIGWINCH)
        assert child.wait(timeout=1) == 0 and triggered
        assert termios.tcgetattr(slave) == saved, 'terminal raw mode leaked'
        if action not in ['resize-display', 'enter']:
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
