package qr

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	qrcode "github.com/skip2/go-qrcode"
	"github.com/xo/terminfo"
	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// ErrTerminalIO reports an operational failure without requiring a diagnostic
// write to the same terminal whose output may be stalled.
var ErrTerminalIO = errors.New("terminal I/O failed")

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
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR|unix.O_NONBLOCK, 0)
	if err != nil {
		return errors.New("controlling terminal unavailable; use --output")
	}
	defer func() { _ = tty.Close() }()
	code, err := qrcode.New(string(payload), qrcode.Medium)
	if err != nil {
		return errors.New("unable to encode QR")
	}
	signalCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGTSTP)
	defer stop()
	ctx, cancel := context.WithCancel(signalCtx)
	defer cancel()
	events := make(chan os.Signal, 1)
	signal.Notify(events, syscall.SIGWINCH)
	defer signal.Stop(events)
	fd := int(tty.Fd())
	if err := unix.SetNonblock(fd, true); err != nil {
		return errors.New("unable to configure terminal I/O; use --output")
	}
	saved, err := term.MakeRaw(fd)
	if err != nil {
		return errors.New("unable to set terminal input mode; use --output")
	}
	defer func() {
		if restoreErr := restoreTerminal(func() error { return term.Restore(fd, saved) }, 200*time.Millisecond); restoreErr != nil {
			err = errors.Join(err, ErrTerminalIO, restoreErr)
		}
	}()
	bitmap := code.Bitmap()
	size := func() (int, int, error) { return term.GetSize(fd) }
	// One reader owns both query replies and close keys. It exits before raw
	// mode is restored, including when a terminal never answers the query.
	// Close keys and below-fit resizes cancel writes here: the display may be
	// waiting for output capacity and cannot consume input or resize events.
	input := make(chan byte, 256)
	readerCtx, cancelReader := context.WithCancel(ctx)
	readerFailure := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer close(input)
		for readerCtx.Err() == nil {
			select {
			case <-events:
				if fits, err := fitsQR(size, bitmap); err != nil || !fits {
					if err != nil {
						readerFailure <- err
					}
					cancel()
					return
				}
			default:
			}
			ready, err := terminalReadable(fd)
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			if err != nil {
				readerFailure <- err
				cancel()
				return
			}
			if !ready {
				continue
			}
			var buf [128]byte
			n, err := unix.Read(fd, buf[:])
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			if err != nil || n == 0 {
				if err == nil {
					err = io.ErrUnexpectedEOF
				}
				readerFailure <- err
				cancel()
				return
			}
			for _, b := range buf[:n] {
				if b == '\r' || b == '\n' || b == 3 {
					cancel()
					return
				}
			}
			for _, b := range buf[:n] {
				select {
				case input <- b:
				case <-readerCtx.Done():
					return
				default:
					// Excess input fails closed without trapping this owner behind
					// the display's blocked write or delaying a later close key.
					readerFailure <- errors.New("terminal input overflow")
					cancel()
					return
				}
			}
		}
	}()
	defer func() {
		cancelReader()
		<-done
		select {
		case failure := <-readerFailure:
			err = errors.Join(err, ErrTerminalIO, failure)
		default:
		}
	}()
	return display(ctx, terminalWriter{ctx: ctx, fd: fd}, size, string(enter), string(exit), bitmap, input)
}

func fitsQR(size func() (int, int, error), bitmap [][]bool) (bool, error) {
	w, h, err := size()
	if err != nil {
		return false, errors.Join(ErrTerminalIO, err)
	}
	return w >= max(len(bitmap[0]), len("Press Enter to close.")) && h >= (len(bitmap)+1)/2+1, nil
}

func display(ctx context.Context, out io.Writer, size func() (int, int, error), enter, exit string, bitmap [][]bool, input <-chan byte) (err error) {
	if fits, err := fitsQR(size, bitmap); err != nil {
		return err
	} else if !fits {
		return errors.New("terminal too small for QR; use --output")
	}
	// Until confirmation, cleanup must never clear the ordinary screen.
	entryAttempted := false
	confirmed := false
	defer func() {
		// Freeze the completed result before cleanup can receive later input.
		canceled := ctx.Err() != nil || errors.Is(err, context.Canceled)
		cleanupSequence := exit
		if confirmed {
			cleanupSequence = "\x1b[0m\x1b[2J\x1b[H" + exit
		}
		var cleanup error
		// An inherited alternate screen must receive neither clear nor exit.
		if entryAttempted {
			if tty, ok := out.(terminalWriter); ok {
				cleanup = tty.cleanup(cleanupSequence)
			} else {
				_, cleanup = io.WriteString(out, cleanupSequence)
			}
		}
		if cleanup != nil {
			// Required cleanup failures remain operational even after user closure.
			// The marker prevents diagnostics to the same undrained terminal.
			cleanup = errors.Join(ErrTerminalIO, cleanup)
		}
		// Healthy user cancellation stays quiet and successful. Explicit terminal
		// failures retain their marker and cause through cancellation.
		if canceled {
			if errors.Is(err, ErrTerminalIO) || errors.Is(cleanup, ErrTerminalIO) {
				err = errors.Join(err, cleanup)
				return
			}
			err = nil
			return
		}
		err = errors.Join(err, cleanup)
		if err != nil {
			// Once probing starts, even successful cleanup cannot make a later
			// diagnostic write safe: stderr may have independent backpressure.
			err = errors.Join(ErrTerminalIO, err)
		}
	}()
	// Initial state, entry, query writes and replies share one budget. Only this
	// phase uses its deadline; a confirmed display remains active until closure.
	err = func() error {
		phaseCtx, cancel := context.WithTimeout(ctx, 750*time.Millisecond)
		defer cancel()
		phaseOut := out
		if tty, ok := out.(terminalWriter); ok {
			tty.ctx = phaseCtx
			phaseOut = tty
		}
		if err := confirmAlternate(phaseCtx, phaseOut, input, "2"); err != nil {
			return err
		}
		if err := phaseCtx.Err(); err != nil {
			return err
		}
		entryAttempted = true
		if _, err := io.WriteString(phaseOut, enter); err != nil {
			return err
		}
		return confirmAlternate(phaseCtx, phaseOut, input, "1")
	}()
	if err != nil {
		return err
	}
	confirmed = true
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if fits, err := fitsQR(size, bitmap); err != nil {
		return err
	} else if !fits {
		return context.Canceled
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
		}
	}
}

// DECRQM must report reset before entry and set after entry. Capability strings
// alone do not establish isolation (tmux can advertise them with alternate-screen off).
// A recording terminal or one that lies about mode state is still owner-trusted.
func confirmAlternate(ctx context.Context, out io.Writer, input <-chan byte, state string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := io.WriteString(out, "\x1b[?1049$p"); err != nil {
		return err
	}
	var reply string
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case b, ok := <-input:
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if !ok {
				return errors.New("alternate screen unconfirmed; use --output")
			}
			if b == '\r' || b == '\n' || b == 3 {
				return context.Canceled
			}
			reply += string(b)
			if len(reply) > 32 {
				reply = reply[len(reply)-32:]
			}
			if strings.HasSuffix(reply, "\x1b[?1049;"+state+"$y") {
				return nil
			}
			if strings.HasSuffix(reply, "$y") {
				return errors.New("alternate screen unconfirmed; use --output")
			}
		}
	}
}

// Restore synchronously: the private TTY must remain open until retries finish.
// Only interrupted calls are retryable; cancellation must not skip cleanup.
func restoreTerminal(restore func() error, budget time.Duration) error {
	deadline := time.Now().Add(budget)
	for {
		err := restore()
		if !errors.Is(err, syscall.EINTR) || !time.Now().Before(deadline) {
			return err
		}
	}
}
