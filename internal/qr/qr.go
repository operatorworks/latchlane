package qr

import (
	"context"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	qrcode "github.com/skip2/go-qrcode"
	"github.com/xo/terminfo"
	"golang.org/x/term"
)

func PNG(payload []byte) ([]byte, error) {
	return qrcode.Encode(string(payload), qrcode.Medium, 512)
}

func Display(payload []byte) (err error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		return errors.New("QR display requires a terminal; use --output")
	}
	capabilities, err := terminfo.Load(os.Getenv("TERM"))
	if err != nil {
		return errors.New("terminal capabilities unavailable; use --output")
	}
	enter, exit := capabilities.Strings[terminfo.EnterCaMode], capabilities.Strings[terminfo.ExitCaMode]
	if len(enter) == 0 || len(exit) == 0 {
		return errors.New("terminal lacks alternate screen; use --output")
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return errors.New("controlling terminal unavailable; use --output")
	}
	defer func() { _ = tty.Close() }()
	code, err := qrcode.New(string(payload), qrcode.Medium)
	if err != nil {
		return errors.New("unable to encode QR")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGTSTP)
	defer stop()
	events := make(chan os.Signal, 1)
	signal.Notify(events, syscall.SIGWINCH)
	defer signal.Stop(events)
	fd := int(tty.Fd())
	saved, err := term.MakeRaw(fd)
	if err != nil {
		return errors.New("unable to set terminal input mode; use --output")
	}
	defer func() { err = errors.Join(err, term.Restore(fd, saved)) }()
	// One reader owns both query replies and close keys. It exits before raw
	// mode is restored, including when a terminal never answers the query.
	input := make(chan byte, 256)
	readerCtx, cancelReader := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer close(input)
		for readerCtx.Err() == nil {
			ready, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, 50)
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if err != nil {
				return
			}
			if ready == 0 {
				continue
			}
			var buf [128]byte
			n, err := tty.Read(buf[:])
			if err != nil || n == 0 {
				return
			}
			for _, b := range buf[:n] {
				select {
				case input <- b:
				case <-readerCtx.Done():
					return
				}
			}
		}
	}()
	defer func() { cancelReader(); <-done }()
	return display(ctx, tty, func() (int, int, error) { return term.GetSize(fd) }, events, string(enter), string(exit), code.Bitmap(), input)
}

func display(ctx context.Context, out io.Writer, size func() (int, int, error), events <-chan os.Signal, enter, exit string, bitmap [][]bool, input <-chan byte) (err error) {
	fits := func() bool {
		w, h, err := size()
		return err == nil && w >= max(len(bitmap[0]), len("Press Enter to close.")) && h >= (len(bitmap)+1)/2+1
	}
	if !fits() {
		return errors.New("terminal too small for QR; use --output")
	}
	// Until confirmation, cleanup must never clear the ordinary screen.
	confirmed := false
	defer func() {
		cleanupSequence := exit
		if confirmed {
			cleanupSequence = "\x1b[0m\x1b[2J\x1b[H" + exit
		}
		_, cleanup := io.WriteString(out, cleanupSequence)
		err = errors.Join(err, cleanup)
	}()
	if _, err = io.WriteString(out, enter); err != nil {
		return err
	}
	if err = confirmAlternate(ctx, out, input); err != nil {
		return err
	}
	confirmed = true
	if ctx.Err() != nil {
		return errors.New("QR display cancelled")
	}
	if !fits() {
		return errors.New("terminal resized below QR size; use --output")
	}
	var screen strings.Builder
	screen.WriteString("\x1b[2J\x1b[H")
	for y := 0; y < len(bitmap); y += 2 {
		for x, top := range bitmap[y] {
			bottom := y+1 < len(bitmap) && bitmap[y+1][x]
			fg, bg := 97, 107
			if top {
				fg = 30
			}
			if bottom {
				bg = 40
			}
			fmt.Fprintf(&screen, "\x1b[%d;%dm▀", fg, bg)
		}
		screen.WriteString("\x1b[0m\r\n")
	}
	screen.WriteString("Press Enter to close.")
	if _, err = fmt.Fprint(out, screen.String()); err != nil {
		return err
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case b, ok := <-input:
			if !ok || b == '\r' || b == '\n' || b == 3 {
				return nil
			}
		case <-events:
			if !fits() {
				return errors.New("terminal resized below QR size; use --output")
			}
		}
	}
}

// DECRQM reports DEC private mode 1049 after entering. Capability strings alone
// do not establish isolation (tmux can advertise them with alternate-screen off).
// A recording terminal or one that lies about mode state is still owner-trusted.
func confirmAlternate(ctx context.Context, out io.Writer, input <-chan byte) error {
	if _, err := io.WriteString(out, "\x1b[?1049$p"); err != nil {
		return err
	}
	timer := time.NewTimer(750 * time.Millisecond)
	defer timer.Stop()
	var reply string
	for {
		select {
		case <-ctx.Done():
			return errors.New("QR display cancelled")
		case <-timer.C:
			return errors.New("alternate screen unconfirmed; use --output")
		case b, ok := <-input:
			if !ok || b == '\r' || b == '\n' || b == 3 {
				return errors.New("alternate screen unconfirmed; use --output")
			}
			reply += string(b)
			if len(reply) > 32 {
				reply = reply[len(reply)-32:]
			}
			if strings.HasSuffix(reply, "\x1b[?1049;1$y") {
				return nil
			}
			if strings.HasSuffix(reply, "$y") {
				return errors.New("alternate screen unconfirmed; use --output")
			}
		}
	}
}
