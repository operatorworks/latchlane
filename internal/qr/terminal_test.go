package qr

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestTerminalCleanupDeadline(t *testing.T) {
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = read.Close(); _ = write.Close() }()
	fd := int(write.Fd())
	if err := unix.SetNonblock(fd, true); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 4096)
	for {
		_, err := unix.Write(fd, data)
		if errors.Is(err, unix.EAGAIN) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	writer := terminalWriter{ctx: ctx, fd: fd}
	if _, err := writer.Write([]byte("NONSECRET")); !errors.Is(err, context.Canceled) {
		t.Fatal("write ignored cancellation")
	}
	start := time.Now()
	if err := writer.cleanup("cleanup"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("undrained cleanup must reach its independent deadline")
	} else if errors.Is(err, ErrTerminalIO) {
		t.Fatal("best-effort cleanup deadline alone must not fail user cancellation")
	}
	if elapsed := time.Since(start); elapsed < 150*time.Millisecond || elapsed > time.Second {
		t.Fatal("cleanup exceeded its bounded independent deadline")
	}
}

func TestTerminalCleanupFailure(t *testing.T) {
	writer := terminalWriter{ctx: context.Background(), fd: -1}
	if err := writer.cleanup("cleanup"); !errors.Is(err, ErrTerminalIO) || !errors.Is(err, unix.EBADF) {
		t.Fatal("native cleanup failure must retain operational classification")
	}
}
