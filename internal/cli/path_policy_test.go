package cli

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/operatorworks/latchlane/internal/overlay"
)

func TestIgnoredReservedQRPaths(t *testing.T) {
	dir := filepath.Join(physicalTempDir(t), "state")
	run := func(args ...string) int {
		return Run(append([]string{"--state-dir", dir, "--non-interactive"}, args...), &bytes.Buffer{}, &bytes.Buffer{})
	}
	if run("init", "--tier", "solo") != 0 || run("peer", "add", "phone") != 0 {
		t.Fatal("fixture initialization failed")
	}
	before, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal("fixture read failed")
	}
	endpoint := netip.AddrPortFrom(netip.MustParsePrefix(overlay.Default).Addr().Prev(), 51820).String()
	for _, ignored := range "\u200c\u200d\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u206a\u206b\u206c\u206d\u206e\u206f\ufeff" {
		for _, canonical := range []string{"state.json", ".lock", ".latchlane-temp", "rendered/wg0.conf", "rendered/peerſ/ﬀ.conf", "iac/inputſ.tfvarſ.jſon", "new/.latchlane-temp"} {
			parts := strings.Split(canonical, "/")
			parts[len(parts)-1] += string(ignored)
			rel := strings.Join(parts, "/") + "/qr.png"
			if run("peer", "qr", "phone", "--endpoint", endpoint, "--output", filepath.Join(dir, rel)) != 2 {
				t.Fatal("reserved alias accepted")
			}
		}
	}
	after, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("reserved alias changed state")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 2 {
		t.Fatal("reserved alias created a parent or artifact")
	}
	safe := "ſafe\u200c/phone.png"
	if run("peer", "qr", "phone", "--endpoint", endpoint, "--output", filepath.Join(dir, safe)) != 0 {
		t.Fatal("safe Unicode rejected")
	}
	if _, err := os.Lstat(filepath.Join(dir, safe)); err != nil {
		t.Fatal("safe Unicode spelling changed")
	}
}
