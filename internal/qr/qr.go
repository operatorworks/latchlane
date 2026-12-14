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
	go func() {
		defer stop()
		var key [1]byte
		for {
			if _, err := tty.Read(key[:]); err != nil || key[0] == '\r' || key[0] == '\n' || key[0] == 3 {
				return
			}
		}
	}()
	return display(ctx, tty, func() (int, int, error) { return term.GetSize(fd) }, events, string(enter), string(exit), code.Bitmap())
}

func display(ctx context.Context, out io.Writer, size func() (int, int, error), events <-chan os.Signal, enter, exit string, bitmap [][]bool) (err error) {
	fits := func() bool {
		w, h, err := size()
		return err == nil && w >= max(len(bitmap[0]), len("Press Enter to close.")) && h >= (len(bitmap)+1)/2+1
	}
	if !fits() {
		return errors.New("terminal too small for QR; use --output")
	}
	defer func() {
		_, cleanup := io.WriteString(out, "\x1b[0m\x1b[2J\x1b[H"+exit)
		err = errors.Join(err, cleanup)
	}()
	if _, err = io.WriteString(out, enter); err != nil {
		return err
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
		case <-events:
			if !fits() {
				return errors.New("terminal resized below QR size; use --output")
			}
		}
	}
}
