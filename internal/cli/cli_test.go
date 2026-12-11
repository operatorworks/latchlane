package cli

import (
	"bytes"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/makiuchi-d/gozxing"
	decoder "github.com/makiuchi-d/gozxing/qrcode"
)

func TestLifecycle(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	run := func(want int, args ...string) string {
		t.Helper()
		var out, diag bytes.Buffer
		if code := Run(append([]string{"--state-dir", dir, "--non-interactive"}, args...), &out, &diag); code != want {
			t.Fatalf("command %v returned %d, expected %d", args, code, want)
		}
		if strings.Contains(out.String(), "PrivateKey") || strings.Contains(diag.String(), "PrivateKey") {
			t.Fatal("secret field in diagnostics")
		}
		return out.String()
	}
	run(0, "init", "--tier", "solo", "--json")
	run(0, "init", "--json")
	run(0, "peer", "add", "phone", "--json")
	run(2, "peer", "add", "phone", "--json")
	run(0, "peer", "list", "--json")
	run(0, "render", "hub", "--json")
	run(0, "render", "peer", "phone", "--endpoint", "192.0.2.1:51820", "--json")
	run(2, "peer", "qr", "phone", "--endpoint", "192.0.2.1:51820")
	path := filepath.Join(dir, "phone.png")
	run(0, "peer", "qr", "phone", "--endpoint", "192.0.2.1:51820", "--output", path)
	run(1, "peer", "qr", "phone", "--endpoint", "192.0.2.1:51820", "--output", path)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal("read PNG failed")
	}
	img, err := png.Decode(bytes.NewReader(raw))
	if err != nil {
		t.Fatal("decode PNG failed")
	}
	bitmap, err := gozxing.NewBinaryBitmapFromImage(img)
	if err != nil {
		t.Fatal("create QR bitmap failed")
	}
	result, err := decoder.NewQRCodeReader().Decode(bitmap, nil)
	want, readErr := os.ReadFile(filepath.Join(dir, "rendered", "peers", "phone.conf"))
	if err != nil || readErr != nil || result.GetText() != string(want) {
		t.Fatal("QR differs from rendered profile")
	}
	run(0, "peer", "remove", "phone", "--yes", "--json")
	run(0, "peer", "remove", "phone", "--yes", "--json")
	run(2, "peer", "add", "phone", "--json")
	if _, err := os.Stat(filepath.Join(dir, "rendered", "peers", "phone.conf")); !os.IsNotExist(err) {
		t.Fatal("retired peer export still present")
	}
}

func TestFutureTiers(t *testing.T) {
	for _, tier := range []string{"family", "team", "company"} {
		t.Run(tier, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			var out, diag bytes.Buffer
			args := []string{"--state-dir", dir, "--non-interactive"}
			if Run(append(args, "init", "--tier", tier, "--json"), &out, &diag) != 0 || !strings.Contains(out.String(), planned(tier)) || strings.Contains(out.String(), "overlay") {
				t.Fatal("incorrect recorded-only result")
			}
			out.Reset()
			if Run(append(args, "peer", "list", "--json"), &out, &diag) != 2 || out.Len() != 0 || !strings.Contains(diag.String(), planned(tier)) {
				t.Fatal("incorrect recorded-only rejection")
			}
		})
	}
}
