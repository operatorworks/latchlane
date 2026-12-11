package qr

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
)

func TestAlternateScreenCleanup(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out bytes.Buffer
	if err := display(ctx, &out, func() (int, int, error) { return 10, 10, nil }, make(chan os.Signal), "enter", "exit", [][]bool{{true}}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.String(), "enter") || !strings.HasSuffix(out.String(), "\x1b[0m\x1b[2J\x1b[Hexit") {
		t.Fatal("alternate screen was not restored")
	}
	out.Reset()
	if err := display(ctx, &out, func() (int, int, error) { return 1, 1, nil }, nil, "enter", "exit", [][]bool{{true}}); err == nil || out.Len() != 0 {
		t.Fatal("unsafe fallback on undersized terminal")
	}
}
