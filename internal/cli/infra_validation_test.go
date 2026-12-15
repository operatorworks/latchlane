package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestPublicKeyFIFORejectsWithoutWriter(t *testing.T) {
	if path := os.Getenv("LATCHLANE_KEY_FIFO_FIXTURE"); path != "" {
		if _, err := readPublicKey(path); err == nil {
			t.Fatal("FIFO accepted")
		}
		return
	}
	path := filepath.Join(t.TempDir(), "public-key")
	if err := unix.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPublicKeyFIFORejectsWithoutWriter$")
	cmd.Env = append(os.Environ(), "LATCHLANE_KEY_FIFO_FIXTURE="+path)
	if err := cmd.Run(); err != nil {
		t.Fatalf("nonblocking public key reader failed or hung: %v", err)
	}
}

func TestStateIndependentStrictInputValidation(t *testing.T) {
	raw, err := os.ReadFile("../../infra/digitalocean/testdata/input-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixtures map[string]map[string]any
	if err := json.Unmarshal(raw, &fixtures); err != nil {
		t.Fatal(err)
	}
	input := fixtures["parity_no_alerts"]
	path := filepath.Join(t.TempDir(), "inputs.json")
	write := func() {
		t.Helper()
		encoded, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, encoded, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	var out, diagnostics bytes.Buffer
	if code := Run([]string{"infra", "validate-inputs", "--inputs", path, "--json"}, &out, &diagnostics); code != 0 {
		t.Fatalf("state independent validation failed: %s", diagnostics.String())
	}
	var validationRecord map[string]json.RawMessage
	if json.Unmarshal(out.Bytes(), &validationRecord) != nil || len(validationRecord) != 2 || validationRecord["inputs_sha256"] == nil || validationRecord["effective_inputs"] == nil {
		t.Fatal("validation record must contain exactly the two fields accepted by host input validation")
	}

	for _, existing := range []bool{false, true} {
		delete(input, "target")
		delete(input, "overlay_cidr")
		if existing {
			for key, value := range fixtures["parity_existing"] {
				input[key] = value
			}
			delete(input, "overlay_cidr")
		}
		write()
		out.Reset()
		if code := Run([]string{"infra", "validate-inputs", "--inputs", path, "--json"}, &out, &diagnostics); code != 0 {
			t.Fatal("defaulted validation failed")
		}
		var result struct {
			Hash      string         `json:"inputs_sha256"`
			Effective map[string]any `json:"effective_inputs"`
		}
		if json.Unmarshal(out.Bytes(), &result) != nil || result.Effective["overlay_cidr"] != "10.231.77.0/24" {
			t.Fatal("missing shared effective overlay default")
		}
		wantTarget := "new"
		if existing {
			wantTarget = "existing"
		}
		original, err := os.ReadFile(path)
		if err != nil || result.Hash != fmt.Sprintf("%x", sha256.Sum256(original)) || result.Effective["target"] != wantTarget {
			t.Fatal("original byte hash or effective target differs")
		}
	}
	input = fixtures["parity_no_alerts"]
	input["target"], input["existing_droplet_id"], input["owner_ssh_public_key"] = "new", "", fixtures["parity_defaults"]["owner_ssh_public_key"]
	for field, malformed := range map[string]any{
		"existing_droplet_id": 12345, "extra_tags": []any{true, 12345}, "name": false,
		"admin_cidrs": []any{1}, "max_monthly_usd": "20", "target": []any{"existing"},
	} {
		old := input[field]
		oldTarget, oldOwner := input["target"], input["owner_ssh_public_key"]
		if field == "existing_droplet_id" {
			input["target"], input["owner_ssh_public_key"] = "existing", ""
		}
		input[field] = malformed
		write()
		if code := Run([]string{"infra", "validate-inputs", "--inputs", path, "--json"}, &out, &diagnostics); code == 0 {
			t.Fatalf("accepted malformed %s", field)
		}
		input[field] = old
		input["target"], input["owner_ssh_public_key"] = oldTarget, oldOwner
	}
}

func TestPublicKeyFailureClassification(t *testing.T) {
	raw, err := os.ReadFile("../../infra/digitalocean/testdata/input-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases map[string]map[string]any
	if json.Unmarshal(raw, &cases) != nil {
		t.Fatal("fixture decode failed")
	}
	for _, field := range []string{"ssh-public-key-file", "owner-ssh-public-key-file"} {
		for _, missing := range []bool{false, true} {
			root := physicalTempDir(t)
			stateDir := filepath.Join(root, "state")
			run := func(args ...string) int {
				return Run(append([]string{"--state-dir", stateDir, "--non-interactive"}, args...), &bytes.Buffer{}, &bytes.Buffer{})
			}
			if run("init", "--tier", "solo", "--iac", "terraform", "--json") != 0 {
				t.Fatal("init failed")
			}
			routine, owner := filepath.Join(root, "routine.pub"), filepath.Join(root, "owner.pub")
			for path, value := range map[string]string{routine: cases["parity_no_alerts"]["ssh_public_key"].(string), owner: cases["parity_no_alerts"]["owner_ssh_public_key"].(string)} {
				if os.WriteFile(path, []byte(value), 0600) != nil {
					t.Fatal("fixture write failed")
				}
			}
			bad := routine
			if field == "owner-ssh-public-key-file" {
				bad = owner
			}
			want := 2
			if missing {
				if os.Remove(bad) != nil {
					t.Fatal("fixture remove failed")
				}
				want = 1
			} else if os.WriteFile(bad, []byte("malformed public text"), 0600) != nil {
				t.Fatal("fixture write failed")
			}
			code := run("infra", "prepare", "--iac", "terraform", "--name", "solo-fixture", "--admin-cidr", cases["parity_no_alerts"]["admin_cidrs"].([]any)[0].(string), "--ssh-public-key-file", routine, "--owner-ssh-public-key-file", owner, "--json")
			if code != want {
				t.Fatalf("%s missing=%v got exit %d want %d", field, missing, code, want)
			}
		}
	}
}

func TestInputFIFORejectsWithoutWriter(t *testing.T) {
	if path := os.Getenv("LATCHLANE_INPUT_FIFO_FIXTURE"); path != "" {
		if code := Run([]string{"infra", "validate-inputs", "--inputs", path, "--json"}, &bytes.Buffer{}, &bytes.Buffer{}); code != 2 {
			t.Fatal("FIFO was not rejected as input")
		}
		return
	}
	path := filepath.Join(t.TempDir(), "inputs")
	if err := unix.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestInputFIFORejectsWithoutWriter$")
	cmd.Env = append(os.Environ(), "LATCHLANE_INPUT_FIFO_FIXTURE="+path)
	if err := cmd.Run(); err != nil {
		t.Fatalf("bounded input reader failed or hung: %v", err)
	}
}

func TestOversizeValidInputsRejected(t *testing.T) {
	raw, err := os.ReadFile("../../infra/digitalocean/testdata/input-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases map[string]json.RawMessage
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	original := append(cases["parity_no_alerts"], bytes.Repeat([]byte(" "), 65536)...)
	path := filepath.Join(t.TempDir(), "inputs")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	if code := Run([]string{"infra", "validate-inputs", "--inputs", path, "--json"}, &bytes.Buffer{}, &bytes.Buffer{}); code != 2 {
		t.Fatal("oversize valid JSON accepted")
	}
}
