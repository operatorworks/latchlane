package cli

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/makiuchi-d/gozxing"
	decoder "github.com/makiuchi-d/gozxing/qrcode"
	"github.com/operatorworks/latchlane/internal/hubinputs"
	"golang.org/x/crypto/ssh"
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

func TestInfrastructureHandoff(t *testing.T) {
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"terraform", "pulumi"} {
		t.Run(tool, func(t *testing.T) {
			root := t.TempDir()
			dir, keyPath := filepath.Join(root, "state"), filepath.Join(root, "fixture.pub")
			publicText := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
			if err := os.WriteFile(keyPath, []byte(publicText+" fixture comment\n"), 0600); err != nil {
				t.Fatal(err)
			}
			run := func(want int, args ...string) []byte {
				t.Helper()
				var out, diag bytes.Buffer
				if Run(append([]string{"--state-dir", dir, "--non-interactive"}, args...), &out, &diag) != want {
					t.Fatalf("unexpected exit for %s", args[0])
				}
				return out.Bytes()
			}
			run(0, "init", "--tier", "solo", "--iac", tool, "--overlay-cidr", "10.231.78.0/29", "--json")
			command := []string{"infra", "prepare", "--iac", tool, "--name", "solo-fixture", "--ssh-public-key-file", keyPath, "--admin-cidr", "8.8.8.8/32", "--json"}
			var report prepared
			if err := json.Unmarshal(run(0, command...), &report); err != nil || report.IaC != tool || report.Hub != "10.231.78.1" {
				t.Fatal("unexpected handoff report")
			}
			raw, err := os.ReadFile(report.Filename)
			if err != nil {
				t.Fatal(err)
			}
			var i hubinputs.Inputs
			if err := json.Unmarshal(raw, &i); err != nil || i.SSHPublicKey != publicText || i.OverlayCIDR != "10.231.78.0/29" {
				t.Fatal("unexpected public handoff fields")
			}
			info, err := os.Stat(report.Filename)
			if err != nil || info.Mode().Perm() != 0600 {
				t.Fatal("unsafe handoff file")
			}
			run(2, append(command, "--max-monthly-usd", "0")...)
			after, err := os.ReadFile(report.Filename)
			if err != nil || !bytes.Equal(raw, after) {
				t.Fatal("invalid input replaced previous handoff")
			}
		})
	}
}
