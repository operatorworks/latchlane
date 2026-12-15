package qr

import (
	"context"
	"errors"
	"io"
	"time"

	"golang.org/x/sys/unix"
)

// The controlling TTY is nonblocking. No goroutine can remain stuck writing
// pixels after cancellation or outlive terminal mode restoration.
type terminalWriter struct {
	ctx context.Context
	fd  int
}

func (w terminalWriter) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		if err := w.ctx.Err(); err != nil {
			return written, err
		}
		n, err := unix.Write(w.fd, p[:min(len(p), 4096)])
		if n > 0 {
			written += n
			p = p[n:]
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.EAGAIN) {
			for w.ctx.Err() == nil {
				ready, err := terminalWritable(w.fd)
				if errors.Is(err, unix.EINTR) {
					continue
				}
				if err != nil {
					return written, errors.Join(ErrTerminalIO, err)
				}
				if ready {
					break
				}
			}
			continue
		}
		if err != nil {
			return written, errors.Join(ErrTerminalIO, err)
		}
		if n == 0 {
			return written, errors.Join(ErrTerminalIO, io.ErrNoProgress)
		}
	}
	return written, nil
}

func (w terminalWriter) cleanup(sequence string) error {
	// Physical output cannot be guaranteed when the terminal stops accepting
	// bytes. Bound this best-effort cleanup independently of display cancellation.
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, err := (terminalWriter{ctx: ctx, fd: w.fd}).Write([]byte(sequence))
	return err
}
