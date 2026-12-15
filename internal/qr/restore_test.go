package qr

import (
	"errors"
	"fmt"
	"syscall"
	"testing"
	"time"
)

func TestRestoreTerminal(t *testing.T) {
	for _, scenario := range []string{"healthy", "interrupted", "persistent", "operational"} {
		t.Run(scenario, func(t *testing.T) {
			calls := 0
			started := time.Now()
			err := restoreTerminal(func() error {
				calls++
				switch scenario {
				case "interrupted":
					if calls == 1 {
						return fmt.Errorf("interrupted restore: %w", syscall.EINTR)
					}
				case "persistent":
					return syscall.EINTR
				case "operational":
					return syscall.EIO
				}
				return nil
			}, 20*time.Millisecond)
			switch scenario {
			case "healthy":
				if err != nil || calls != 1 {
					t.Fatal("healthy restore failed")
				}
			case "interrupted":
				if err != nil || calls != 2 {
					t.Fatal("transient interruption did not retain success")
				}
			case "persistent":
				if !errors.Is(err, syscall.EINTR) || calls < 2 || time.Since(started) < 20*time.Millisecond {
					t.Fatal("persistent interruption did not exhaust retry budget")
				}
			case "operational":
				if !errors.Is(err, syscall.EIO) || calls != 1 {
					t.Fatal("nonretryable failure retried or lost")
				}
			}
			if time.Since(started) > time.Second {
				t.Fatal("restore exceeded cleanup budget")
			}
		})
	}
}
