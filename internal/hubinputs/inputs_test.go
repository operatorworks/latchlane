package hubinputs

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestContract(t *testing.T) {
	raw, err := os.ReadFile("../../infra/digitalocean/testdata/input-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases map[string]json.RawMessage
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	base, err := Decode(bytes.NewReader(cases["parity_no_alerts"]))
	if err != nil {
		t.Fatal(err)
	}
	existing := base
	existing.Target, existing.ExistingDropletID, existing.OwnerSSHPublicKey = "existing", "12345", ""
	for _, valid := range []Inputs{base, existing} {
		data, err := json.Marshal(valid)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := Decode(bytes.NewReader(data))
		if err != nil || decoded.Target != valid.Target || decoded.ExtraTags == nil {
			t.Fatal("round trip failed")
		}
	}
	for name, mutate := range map[string]func(*Inputs){
		"target":         func(i *Inputs) { i.Target = "other" },
		"missing owner":  func(i *Inputs) { i.OwnerSSHPublicKey = "" },
		"same owner":     func(i *Inputs) { i.OwnerSSHPublicKey = i.SSHPublicKey },
		"new ID":         func(i *Inputs) { i.ExistingDropletID = "12345" },
		"duplicate tags": func(i *Inputs) { i.ExtraTags = []string{"test", "test"} },
		"hub tag":        func(i *Inputs) { i.ExtraTags = []string{i.Name} },
		"bad tag":        func(i *Inputs) { i.ExtraTags = []string{"bad tag"} },
	} {
		t.Run(name, func(t *testing.T) {
			i := base
			mutate(&i)
			if _, err := i.Validate(); err == nil {
				t.Fatal("accepted invalid input")
			}
		})
	}
	for _, id := range []string{"", "0", "01", "+1", "2147483648", "1.0", " 1"} {
		i := existing
		i.ExistingDropletID = id
		if _, err := i.Validate(); err == nil {
			t.Fatal("accepted invalid ID")
		}
	}
	for _, field := range []string{"owner_ssh_public_key", "extra_tags", "existing_droplet_id", "target"} {
		var obj map[string]any
		if err := json.Unmarshal(cases["parity_no_alerts"], &obj); err != nil {
			t.Fatal(err)
		}
		obj[field] = nil
		data, _ := json.Marshal(obj)
		if _, err := Decode(bytes.NewReader(data)); err == nil {
			t.Fatal("accepted null")
		}
	}
	var unknown map[string]any
	if err := json.Unmarshal(cases["parity_no_alerts"], &unknown); err != nil {
		t.Fatal(err)
	}
	unknown["unknown"] = true
	data, _ := json.Marshal(unknown)
	if _, err := Decode(bytes.NewReader(data)); err == nil || err.Error() != "invalid public IaC input fields" {
		t.Fatalf("expected unknown-field rejection, got %v", err)
	}
}

func TestPublicFileBoundary(t *testing.T) {
	raw, err := os.ReadFile("../../infra/digitalocean/testdata/input-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases map[string]json.RawMessage
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	valid := []byte(cases["parity_no_alerts"])
	dir := t.TempDir()
	regular := filepath.Join(dir, "inputs")
	if err := os.WriteFile(regular, valid, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(regular); err != nil {
		t.Fatal("valid original rejected")
	}
	got, err := ReadFile(regular)
	if err != nil || !bytes.Equal(got, valid) {
		t.Fatal("original bytes changed")
	}
	// Whitespace makes the original oversized without changing its decoded value.
	oversized := append(append([]byte{}, valid...), bytes.Repeat([]byte(" "), 65537)...)
	if _, err := Decode(bytes.NewReader(oversized)); err != nil {
		t.Fatal("control JSON invalid")
	}
	if err := os.WriteFile(regular, oversized, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(regular); err == nil {
		t.Fatal("oversized original accepted")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(regular, link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := unix.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{link, fifo, dir} {
		done := make(chan error, 1)
		go func() { _, err := LoadFile(path); done <- err }()
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("nonregular input accepted")
			}
		case <-time.After(time.Second):
			t.Fatal("public file open blocked")
		}
	}
}

func TestReadBoundedCallerLimits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "public")
	if err := os.WriteFile(path, []byte("boundary"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, limit := range []int64{-1, 0, math.MaxInt64} {
		if _, err := ReadBounded(path, limit); err == nil {
			t.Fatal("invalid limit accepted")
		}
	}
	if _, err := ReadBounded(path, 7); !errors.Is(err, ErrFileTooLarge) {
		t.Fatal("oversize error classification lost")
	}
	raw, err := ReadBounded(path, 8)
	if err != nil || string(raw) != "boundary" {
		t.Fatal("exact bound rejected")
	}
}
