package cli

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"image/png"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/makiuchi-d/gozxing"
	decoder "github.com/makiuchi-d/gozxing/qrcode"
	"github.com/operatorworks/latchlane/internal/hubinputs"
	"github.com/operatorworks/latchlane/internal/overlay"
	"github.com/operatorworks/latchlane/internal/state"
	"golang.org/x/crypto/ssh"
)

func physicalTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatalf("protect physical temporary root: %v", err)
	}
	return dir
}

func TestLifecycle(t *testing.T) {
	dir := filepath.Join(physicalTempDir(t), "state")
	privateKeys := map[state.PrivateKey]bool{}
	run := func(want int, args ...string) string {
		t.Helper()
		var out, diag bytes.Buffer
		if code := Run(append([]string{"--state-dir", dir, "--non-interactive"}, args...), &out, &diag); code != want {
			t.Fatalf("command %v returned %d, expected %d", args, code, want)
		}
		if strings.Contains(out.String(), "PrivateKey") || strings.Contains(diag.String(), "PrivateKey") {
			t.Fatal("secret field in diagnostics")
		}
		if want != 0 && (args[len(args)-1] == "--json" || args[len(args)-1] == "-json=true") && (out.Len() != 0 || !json.Valid(diag.Bytes())) {
			t.Fatal("expected JSON failure on stderr and empty stdout")
		}
		if raw, err := os.ReadFile(filepath.Join(dir, "state.json")); err == nil {
			var saved state.State
			if err := json.Unmarshal(raw, &saved); err != nil {
				t.Fatal("cannot inspect saved state")
			}
			privateKeys[saved.Network.Hub.Private] = true
			for _, peer := range saved.Network.Peers {
				privateKeys[peer.Key.Private] = true
			}
		}
		for key := range privateKeys {
			if strings.Contains(out.String(), string(key)) || strings.Contains(diag.String(), string(key)) {
				t.Fatal("key in CLI output")
			}
		}
		return out.String()
	}
	run(2, "init", "--bogus", "--json")
	run(2, "init", "--bogus", "-json=true")
	run(2, "init", "--tier", "solo", "--overlay-cidr", "10.42.0.0/24", "--json")
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("invalid init created state")
	}
	run(0, "init", "--tier", "solo", "--json")
	run(0, "init", "--json")
	run(0, "peer", "add", "phone", "--json")
	run(2, "peer", "add", "phone", "--json")
	run(0, "peer", "list", "--json")
	endpoint := netip.AddrPortFrom(netip.MustParsePrefix(overlay.Default).Addr().Prev(), 51820).String()
	// Reject reserved ancestors before creating even the first missing parent,
	// including canonical files for peers that have not been enrolled yet.
	for _, rel := range []string{"state.json/qr.png", ".lock/qr.png", "rendered/wg0.conf/qr.png", "rendered/peers/future.conf/qr.png", "iac/inputs.tfvars.json/qr.png", "new/.latchlane-temp/qr.png", "Rendered/Peers/Future.CONF/qr.png", "IAC/INPUTS.TFVARS.JSON/qr.png", ".latchlane-reserved.png", "rendered/peerſ/phone.conf/code.png", "rendered/peers/ﬀ.conf/code.png", "iac/inputſ.tfvarſ.jſon/code.png"} {
		run(2, "peer", "qr", "phone", "--endpoint", endpoint, "--output", filepath.Join(dir, rel))
	}
	for _, rel := range []string{"rendered", "iac", "new", "Rendered", "IAC"} {
		if _, err := os.Lstat(filepath.Join(dir, rel)); !os.IsNotExist(err) {
			t.Fatal("reserved QR path created a parent")
		}
	}
	for _, rel := range []string{"rendered/custom/qr.png", "iac/qr/phone.png", "new/qr.png", "safe.png/qr.png", "安全/phone.png", "rendered/peerſ/custom/phone.png"} {
		run(0, "peer", "qr", "phone", "--endpoint", endpoint, "--output", filepath.Join(dir, rel))
	}
	run(0, "render", "hub", "--json")
	run(2, "render", "peer", "phone", "--endpoint", "10.231.77.1:51820", "--json")
	run(0, "render", "peer", "phone", "--endpoint", endpoint, "--json")
	run(2, "peer", "qr", "phone", "--endpoint", endpoint)
	path := filepath.Join(dir, "phone.png")
	run(0, "peer", "qr", "phone", "--endpoint", endpoint, "--output", path)
	run(1, "peer", "qr", "phone", "--endpoint", endpoint, "--output", path)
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
	result, err := decoder.NewQRCodeReader().Decode(bitmap, map[gozxing.DecodeHintType]any{gozxing.DecodeHintType_PURE_BARCODE: true})
	want, readErr := os.ReadFile(filepath.Join(dir, "rendered", "peers", "phone.conf"))
	if err != nil || readErr != nil || result.GetText() != string(want) {
		t.Fatal("QR differs from rendered profile")
	}
	for _, field := range []string{"\nAddress = 10.231.77.2/32\n", "\nAllowedIPs = 10.231.77.0/24\n", "\nPersistentKeepalive = 25\n"} {
		if !bytes.Contains(want, []byte(field)) {
			t.Fatal("incorrect spoke route or keepalive")
		}
	}
	for _, field := range []string{"\nDNS =", "0.0.0.0/0", "\nPostUp ="} {
		if bytes.Contains(want, []byte(field)) {
			t.Fatal("unexpected route, resolver, or hook")
		}
	}
	run(0, "peer", "add", "future", "--json")
	run(0, "render", "peer", "future", "--endpoint", endpoint, "--json")
	run(0, "peer", "remove", "future", "--yes", "--json")
	run(0, "peer", "remove", "future", "--yes", "--json")
	run(0, "peer", "remove", "phone", "--yes", "--json")
	run(0, "peer", "remove", "phone", "--yes", "--json")
	run(2, "peer", "add", "phone", "--json")
	if _, err := os.Stat(filepath.Join(dir, "rendered", "peers", "phone.conf")); !os.IsNotExist(err) {
		t.Fatal("retired peer export still present")
	}
}

func TestConcurrentPeerRegistration(t *testing.T) {
	dir := filepath.Join(physicalTempDir(t), "state")
	run := func(args ...string) int {
		return Run(append([]string{"--state-dir", dir, "--non-interactive"}, args...), &bytes.Buffer{}, &bytes.Buffer{})
	}
	if run("init", "--tier", "solo", "--json") != 0 {
		t.Fatal("init failed")
	}
	var peers sync.WaitGroup
	results := make(chan int, 2)
	for range 2 {
		peers.Go(func() { results <- run("peer", "add", "phone", "--json") })
	}
	peers.Wait()
	first, second := <-results, <-results
	if min(first, second) != 0 || max(first, second) != 2 {
		t.Fatal("concurrent registrations did not produce one success and one duplicate")
	}
}

func TestFutureTiers(t *testing.T) {
	for tier, message := range map[string]string{
		"family":  "Family is planned. Latchlane recorded your choice.",
		"team":    "Team is planned. Latchlane recorded your choice.",
		"company": "Company is planned. Latchlane recorded your choice.",
	} {
		t.Run(tier, func(t *testing.T) {
			dir := filepath.Join(physicalTempDir(t), "state")
			var out, diag bytes.Buffer
			args := []string{"--state-dir", dir, "--non-interactive"}
			var result recorded
			if Run(append(args, "init", "--tier", tier, "--json"), &out, &diag) != 0 ||
				json.Unmarshal(out.Bytes(), &result) != nil || result.Message != message ||
				result.Status != "recorded_only" || strings.Contains(out.String(), "overlay") {
				t.Fatal("incorrect recorded-only result")
			}
			out.Reset()
			var failure struct {
				Error string `json:"error"`
			}
			if Run(append(args, "peer", "list", "--json"), &out, &diag) != 2 || out.Len() != 0 ||
				json.Unmarshal(diag.Bytes(), &failure) != nil || failure.Error != message {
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
			root := physicalTempDir(t)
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
			ownerPath := filepath.Join(root, "owner.pub")
			if err := os.WriteFile(ownerPath, []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4/"), 0600); err != nil {
				t.Fatal(err)
			}
			command := []string{"infra", "prepare", "--owner-ssh-public-key-file", ownerPath, "--iac", tool, "--name", "solo-fixture", "--ssh-public-key-file", keyPath, "--admin-cidr", "8.8.8.8/32", "--json"}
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
			run(2, append(command, "--target", "existing", "--existing-droplet-id", "12345")...)
			existing := append([]string{}, command[:2]...)
			existing = append(existing, command[4:]...)
			existing = append(existing, "--target", "existing", "--existing-droplet-id", "12345")
			run(0, existing...)
			data, err := os.ReadFile(report.Filename)
			if err != nil {
				t.Fatal(err)
			}
			decoded, err := hubinputs.Decode(bytes.NewReader(data))
			if err != nil || decoded.Target != "existing" || decoded.ExistingDropletID != "12345" || decoded.OwnerSSHPublicKey != "" {
				t.Fatal("existing handoff failed")
			}

		})
	}
}

func TestParseErrorJSONRecovery(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		json bool
	}{
		{"operand before json", []string{"--tier", "solo", "extra", "--json"}, true},
		{"operand after terminator", []string{"--", "extra", "--json"}, false},
		{"literal known value", []string{"--tier", "--json"}, false},
		{"unknown value", []string{"--bogus", "val", "--json"}, true},
		{"known value", []string{"--bogus", "val", "--tier", "--json"}, false},
		{"terminator", []string{"--bogus", "val", "--", "--json"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, diag bytes.Buffer
			if code := Run(append([]string{"init"}, tc.args...), &out, &diag); code != 2 || out.Len() != 0 || json.Valid(diag.Bytes()) != tc.json {
				t.Fatal("incorrect parse-error output format")
			}
		})
	}
}

func TestInfraValidate(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "infra", "digitalocean", "testdata", "input-cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixtures map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fixtures); err != nil {
		t.Fatal(err)
	}
	valid := string(fixtures["parity_no_alerts"])
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(valid), &fields); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		raw  string
		code int
	}{
		"valid":              {valid, 0},
		"budget typo":        {strings.Replace(valid, `"max_monthly_usd"`, `"max_montly_usd"`, 1), 2},
		"quoted budget":      {strings.Replace(valid, `"max_monthly_usd": `+string(fields["max_monthly_usd"]), `"max_monthly_usd": "20"`, 1), 2},
		"null budget":        {strings.Replace(valid, `"max_monthly_usd": `+string(fields["max_monthly_usd"]), `"max_monthly_usd": null`, 1), 2},
		"invalid field":      {strings.Replace(valid, string(fields["region"]), `"SYNTHETIC_INVALID_VALUE"`, 1), 2},
		"invalid SSH key":    {strings.Replace(valid, string(fields["ssh_public_key"]), `"SYNTHETIC_INVALID_VALUE"`, 1), 2},
		"trailing malformed": {valid + " {", 2},
		"trailing value":     {valid + " {}", 2},
		"oversize":           {valid + strings.Repeat(" ", 1<<20), 2},
	} {
		t.Run(name, func(t *testing.T) {
			base := physicalTempDir(t)
			input := filepath.Join(base, "inputs.tfvars.json")
			if err := os.WriteFile(input, []byte(tc.raw), 0600); err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(base, "must-not-exist")
			var out, diag bytes.Buffer
			if code := Run([]string{"--state-dir", dir, "infra", "validate", "--inputs-file", input, "--json"}, &out, &diag); code != tc.code {
				t.Fatalf("exit %d, want %d", code, tc.code)
			}
			if tc.code == 0 {
				if strings.TrimSpace(out.String()) != `{"valid":true}` || diag.Len() != 0 {
					t.Fatal("unexpected validation result")
				}
			} else if out.Len() != 0 || !json.Valid(diag.Bytes()) || strings.Contains(diag.String(), "SYNTHETIC_INVALID_VALUE") || strings.Contains(diag.String(), base) {
				t.Fatal("unsanitized validation error")
			}
			entries, err := os.ReadDir(base)
			if err != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(input) {
				t.Fatal("validation created state or artifacts")
			}
		})
	}
	for _, input := range []string{"", "inputs.tfvars.json"} {
		var out, diag bytes.Buffer
		if Run([]string{"infra", "validate", "--inputs-file", input, "--json"}, &out, &diag) != 2 || out.Len() != 0 || !json.Valid(diag.Bytes()) {
			t.Fatal("accepted nonabsolute input file")
		}
	}
}

func TestUnknownActionOutput(t *testing.T) {
	for _, tc := range []struct {
		args []string
		json bool
	}{
		{[]string{"peer", "ad", "phone", "--json"}, true},
		{[]string{"peer", "ad", "phone"}, false},
		{[]string{"peer", "ad", "--", "--json"}, false},
		{[]string{"peer", "--", "--json"}, false},
		{[]string{"peer", "--json"}, true},
		{[]string{"peer", "ad", "--json=false"}, false},
		{[]string{"unknown", "--json"}, true},
	} {
		var out, diag bytes.Buffer
		if Run(tc.args, &out, &diag) != 2 || out.Len() != 0 || json.Valid(diag.Bytes()) != tc.json {
			t.Fatal("dispatch output format mismatch")
		}
	}
}

func TestValidateHumanOutput(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "infra", "digitalocean", "testdata", "input-cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixtures map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fixtures); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(physicalTempDir(t), "inputs.json")
	if err := os.WriteFile(path, fixtures["parity_no_alerts"], 0600); err != nil {
		t.Fatal(err)
	}
	var out, diag bytes.Buffer
	if Run([]string{"infra", "validate", "--inputs-file", path}, &out, &diag) != 0 || out.String() != "Inputs are valid.\n" || diag.Len() != 0 {
		t.Fatal("unexpected human validation status")
	}
}

func TestGlobalParseErrorJSONRecovery(t *testing.T) {
	for _, tc := range []struct {
		args []string
		json bool
	}{
		{[]string{"--state-dri", "PATH", "peer", "list", "--json"}, true},
		{[]string{"--state-dir", "--json", "--bad", "peer", "list"}, false},
		{[]string{"--bad", "init", "--tier", "--json"}, false},
		{[]string{"--bad", "infra", "validate", "--inputs-file", "--json"}, false},
		{[]string{"--bad", "infra", "prepare", "--name", "--json"}, false},
		{[]string{"--bad", "peer", "list", "--json", "--json=false"}, false},
		{[]string{"--bad", "peer", "list", "--", "--json"}, false},
		{[]string{"--bad", "--", "peer", "list", "--json"}, false},
		{[]string{"--bad", "peer", "qr", "phone", "--json"}, false},
		{[]string{"--bad", "peer", "list", "--json=invalid"}, false},
		{[]string{"--non-interactive=true", "--bad", "render", "peer", "phone", "--endpoint", "--json"}, false},
	} {
		var out, diag bytes.Buffer
		if code := Run(tc.args, &out, &diag); code != 2 || out.Len() != 0 || json.Valid(diag.Bytes()) != tc.json {
			t.Fatalf("incorrect recovery for %q", tc.args)
		}
	}
}

func TestInvalidStatePathClassification(t *testing.T) {
	base := physicalTempDir(t)
	for _, shape := range []string{"root-symlink", "ancestor-symlink", "root-file", "ancestor-file", "lock-symlink", "lock-directory"} {
		t.Run(shape, func(t *testing.T) {
			path := filepath.Join(base, shape)
			switch shape {
			case "root-symlink", "ancestor-symlink":
				if err := os.Symlink(base, path); err != nil {
					t.Fatal(err)
				}
			case "root-file", "ancestor-file":
				if err := os.WriteFile(path, []byte("NONSECRET"), 0600); err != nil {
					t.Fatal(err)
				}
			case "lock-symlink", "lock-directory":
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
				if shape == "lock-directory" {
					if err := os.Mkdir(filepath.Join(path, ".lock"), 0700); err != nil {
						t.Fatal(err)
					}
				} else if err := os.Symlink(filepath.Join(base, "absent"), filepath.Join(path, ".lock")); err != nil {
					t.Fatal(err)
				}
			}
			if strings.HasPrefix(shape, "ancestor") {
				path = filepath.Join(path, "state")
			}
			var out, diag bytes.Buffer
			code := Run([]string{"--state-dir", path, "--non-interactive", "init", "--tier", "family", "--json"}, &out, &diag)
			if code != 2 || out.Len() != 0 || !json.Valid(diag.Bytes()) || strings.Contains(diag.String(), base) {
				t.Fatalf("unsafe path did not produce sanitized input failure: code=%d diag=%s", code, diag.String())
			}
		})
	}
}

func TestZeroIdentityRejectedWithoutPublication(t *testing.T) {
	for _, identity := range []string{"hub", "peer"} {
		t.Run(identity, func(t *testing.T) {
			dir := filepath.Join(physicalTempDir(t), "state")
			run := func(args ...string) int {
				return Run(append([]string{"--state-dir", dir, "--non-interactive"}, args...), io.Discard, io.Discard)
			}
			if run("init", "--tier", "solo", "--json") != 0 || run("peer", "add", "phone", "--json") != 0 {
				t.Fatal("initialize identity fixture")
			}
			path := filepath.Join(dir, "state.json")
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal("read fixture")
			}
			var record state.State
			if json.Unmarshal(raw, &record) != nil {
				t.Fatal("decode fixture")
			}
			zero := make([]byte, 32)
			key, err := ecdh.X25519().NewPrivateKey(zero)
			if err != nil {
				t.Fatal("derive synthetic identity")
			}
			pair := state.KeyPair{Private: state.PrivateKey(base64.StdEncoding.EncodeToString(zero)), Public: state.PublicKey(base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()))}
			if identity == "hub" {
				record.Network.Hub = pair
			} else {
				record.Network.Peers[0].Key = pair
			}
			raw, err = json.Marshal(record)
			if err != nil || os.WriteFile(path, raw, 0600) != nil {
				t.Fatal("write synthetic fixture")
			}
			for _, args := range [][]string{{"peer", "list", "--json"}, {"render", "hub", "--json"}} {
				if run(args...) != 1 {
					t.Fatal("invalid identity was accepted")
				}
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(raw, after) {
				t.Fatal("invalid state changed")
			}
			if _, err := os.Lstat(filepath.Join(dir, "rendered")); !os.IsNotExist(err) {
				t.Fatal("invalid identity published a profile")
			}
		})
	}
}

func TestInvalidArtifactShapes(t *testing.T) {
	for _, output := range []string{"hub", "qr"} {
		for _, shape := range []string{"parent-file", "parent-symlink", "leaf-symlink"} {
			t.Run(output+"/"+shape, func(t *testing.T) {
				base := physicalTempDir(t)
				dir := filepath.Join(base, "state")
				run := func(args ...string) (int, string) {
					var diagnostic bytes.Buffer
					code := Run(append([]string{"--state-dir", dir, "--non-interactive"}, args...), io.Discard, &diagnostic)
					return code, diagnostic.String()
				}
				if code, _ := run("init", "--tier", "solo", "--json"); code != 0 {
					t.Fatal("init fixture")
				}
				if code, _ := run("peer", "add", "phone", "--json"); code != 0 {
					t.Fatal("add fixture")
				}
				parent, leaf := "rendered", "wg0.conf"
				if output == "qr" {
					parent, leaf = "phone.png", "qr.png"
				}
				target := filepath.Join(base, "target")
				if err := os.WriteFile(target, []byte("sentinel"), 0600); err != nil {
					t.Fatal(err)
				}
				invalid := filepath.Join(dir, parent)
				switch shape {
				case "parent-file":
					if err := os.WriteFile(invalid, []byte("sentinel"), 0600); err != nil {
						t.Fatal(err)
					}
				case "parent-symlink":
					if err := os.Symlink(base, invalid); err != nil {
						t.Fatal(err)
					}
				case "leaf-symlink":
					if err := os.Mkdir(invalid, 0700); err != nil {
						t.Fatal(err)
					}
					invalid = filepath.Join(invalid, leaf)
					if err := os.Symlink(target, invalid); err != nil {
						t.Fatal(err)
					}
				}
				before, err := os.Lstat(invalid)
				if err != nil {
					t.Fatal(err)
				}
				args := []string{"render", "hub", "--json"}
				if output == "qr" {
					prefix := netip.MustParsePrefix(overlay.Default)
					endpoint := overlay.Spokes(prefix)[len(overlay.Spokes(prefix))-1].Next().Next().String() + ":51820"
					args = []string{"peer", "qr", "phone", "--endpoint", endpoint, "--output", filepath.Join(dir, parent, leaf)}
				}
				code, diagnostic := run(args...)
				if code != 2 || strings.Contains(diagnostic, dir) {
					t.Fatal("invalid artifact shape was not sanitized input failure")
				}
				after, err := os.Lstat(invalid)
				if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() {
					t.Fatal("invalid object changed")
				}
				if before.Mode().IsRegular() {
					data, err := os.ReadFile(invalid)
					if err != nil || string(data) != "sentinel" {
						t.Fatal("invalid file bytes changed")
					}
				}
				data, err := os.ReadFile(target)
				if err != nil || string(data) != "sentinel" {
					t.Fatal("symlink target changed")
				}
			})
		}
	}
}

// Compare bytes and object identities privately; never include state in failures.
func privateTree(t *testing.T, root string) func() {
	t.Helper()
	type entry struct {
		info   fs.FileInfo
		data   []byte
		target string
	}
	before := map[string]entry{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		e := entry{info: info}
		if info.Mode().IsRegular() {
			e.data, err = os.ReadFile(path)
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			e.target, err = os.Readlink(path)
		}
		before[path] = e
		return err
	})
	if err != nil {
		t.Fatal("snapshot private fixture")
	}
	return func() {
		t.Helper()
		for path, e := range before {
			info, err := os.Lstat(path)
			if err != nil || !os.SameFile(e.info, info) || e.info.Mode() != info.Mode() {
				t.Fatal("private fixture identity or mode changed")
			}
			if info.Mode().IsRegular() {
				raw, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(raw, e.data) {
					t.Fatal("private fixture bytes changed")
				}
			}
			if info.Mode()&fs.ModeSymlink != 0 {
				target, err := os.Readlink(path)
				if err != nil || target != e.target {
					t.Fatal("private fixture link changed")
				}
			}
		}
	}
}

func TestInitializationDedicatedStorage(t *testing.T) {
	for _, shape := range []string{"empty", "stages", "artifacts", "unrelated", "malformed", "unknown"} {
		t.Run(shape, func(t *testing.T) {
			dir := physicalTempDir(t)
			write := func(name, data string) {
				t.Helper()
				if os.WriteFile(filepath.Join(dir, name), []byte(data), 0600) != nil {
					t.Fatal("write private fixture")
				}
			}
			write(".lock", "")
			switch shape {
			case "stages":
				write(".latchlane-interrupted", "NONSECRET stage")
				if os.Chmod(filepath.Join(dir, ".latchlane-interrupted"), 0400) != nil {
					t.Fatal("protect interrupted stage")
				}
				if os.Mkdir(filepath.Join(dir, ".latchlane-dir-interrupted"), 0700) != nil {
					t.Fatal("stage fixture")
				}
				write(".latchlane-dir-interrupted/retained", "NONSECRET nested stage")
				if os.Chmod(filepath.Join(dir, ".latchlane-dir-interrupted"), 0500) != nil {
					t.Fatal("protect interrupted directory stage")
				}
				t.Cleanup(func() { _ = os.Chmod(filepath.Join(dir, ".latchlane-dir-interrupted"), 0700) })
				if os.Symlink("absent", filepath.Join(dir, ".latchlane-link-interrupted")) != nil {
					t.Fatal("stage link fixture")
				}
			case "artifacts":
				if os.MkdirAll(filepath.Join(dir, "rendered", "peers"), 0700) != nil {
					t.Fatal("artifact fixture")
				}
				write("rendered/wg0.conf", "NONSECRET unrelated hub")
				write("rendered/peers/phone.conf", "NONSECRET unrelated phone")
			case "unrelated":
				write("unrelated", "NONSECRET unrelated file")
			case "malformed":
				write("state.json", "{")
			case "unknown":
				write("state.json", `{"schema_version":99}`)
			}
			unchanged := privateTree(t, dir)
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal("inspect fixture entries")
			}
			var out, diag bytes.Buffer
			code := Run([]string{"--state-dir", dir, "--non-interactive", "init", "--tier", "solo", "--json"}, &out, &diag)
			want := 2
			if shape == "empty" || shape == "stages" {
				want = 0
			}
			if shape == "malformed" || shape == "unknown" {
				want = 1
			}
			if code != want {
				t.Fatalf("initialization exit %d, want %d", code, want)
			}
			unchanged()
			if want != 0 {
				after, err := os.ReadDir(dir)
				if err != nil || len(after) != len(entries) {
					t.Fatal("refused initialization created entries")
				}
				if out.Len() != 0 || !json.Valid(diag.Bytes()) {
					t.Fatal("invalid initialization diagnostic")
				}
				if want == 2 {
					if !strings.Contains(diag.String(), "dedicated state directory") {
						t.Fatal("missing dedicated storage hint")
					}
					if _, err := os.Lstat(filepath.Join(dir, "state.json")); !os.IsNotExist(err) {
						t.Fatal("ambiguous initialization published state")
					}
				}
				return
			}
			// An initialized root may contain managed artifacts and unrelated exports.
			write("retained", "NONSECRET existing export")
			unchanged = privateTree(t, dir)
			if Run([]string{"--state-dir", dir, "--non-interactive", "init", "--json"}, io.Discard, io.Discard) != 0 {
				t.Fatal("valid initialization not idempotent")
			}
			unchanged()
		})
	}
}

func TestStatePathUTF8JSONBoundary(t *testing.T) {
	base := physicalTempDir(t)
	invalid := filepath.Join(base, "new", string([]byte{0xff}), "state")
	for _, args := range [][]string{{"init", "--tier", "solo", "--json"}, {"render", "hub", "--json"}} {
		var out, diag bytes.Buffer
		code := Run(append([]string{"--state-dir", invalid, "--non-interactive"}, args...), &out, &diag)
		var failure struct{ Error string }
		want := "State directory must use valid UTF-8."
		if args[0] == "render" {
			want = "Initialize state first."
		}
		if code != 2 || out.Len() != 0 || json.Unmarshal(diag.Bytes(), &failure) != nil || failure.Error != want {
			t.Fatal("invalid UTF-8 state path did not produce sanitized JSON refusal")
		}
		if entries, err := os.ReadDir(base); err != nil || len(entries) != 0 {
			t.Fatal("invalid UTF-8 state path created state or artifacts")
		}
	}
	// Preserve composed and decomposed spelling, without normalization.
	for _, name := range []string{"安全-é", "安全-e\u0301"} {
		dir := filepath.Join(base, name)
		for _, args := range [][]string{{"init", "--tier", "solo", "--json"}, {"render", "hub", "--json"}} {
			var out, diag bytes.Buffer
			if Run(append([]string{"--state-dir", dir, "--non-interactive"}, args...), &out, &diag) != 0 {
				t.Fatal("valid Unicode state path refused")
			}
			if args[0] == "render" {
				var result struct{ Filename string }
				if json.Unmarshal(out.Bytes(), &result) != nil || result.Filename != filepath.Join(dir, "rendered", "wg0.conf") {
					t.Fatal("JSON filename changed Unicode spelling")
				}
				info, err := os.Stat(result.Filename)
				if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
					t.Fatal("Unicode JSON filename does not reference private output")
				}
			}
		}
	}
}
