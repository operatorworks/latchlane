package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestRawDefaultStateBases(t *testing.T) {
	base := physicalTempDir(t)
	a, b := filepath.Join(base, "a"), filepath.Join(base, "b")
	for _, path := range []string{a, filepath.Join(b, "target")} {
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(a, "link")
	if err := os.Symlink(filepath.Join(b, "target"), link); err != nil {
		t.Fatal(err)
	}
	for _, useHome := range []bool{false, true} {
		t.Setenv("XDG_STATE_HOME", link+"/../chosen")
		t.Setenv("HOME", a)
		if useHome {
			t.Setenv("XDG_STATE_HOME", "")
			t.Setenv("HOME", link+"/..")
		}
		var out, diag bytes.Buffer
		if Run([]string{"--non-interactive", "init", "--tier", "solo", "--json"}, &out, &diag) != 2 || out.Len() != 0 || !json.Valid(diag.Bytes()) || bytes.Contains(diag.Bytes(), []byte(base)) {
			t.Fatal("raw default not rejected safely")
		}
		for _, parent := range []string{a, b} {
			for _, child := range []string{"chosen", ".local"} {
				if _, err := os.Lstat(filepath.Join(parent, child)); !os.IsNotExist(err) {
					t.Fatal("invalid default wrote a possible destination")
				}
			}
		}
		// Explicit state always takes precedence over even an invalid default.
		if Run([]string{"--state-dir", filepath.Join(base, "explicit"), "--non-interactive", "init", "--tier", "solo"}, &out, &diag) != 0 {
			t.Fatal("default overrode explicit state")
		}
	}
	for _, xdg := range []string{"relative", link, a + "/./chosen"} {
		t.Setenv("XDG_STATE_HOME", xdg)
		if Run([]string{"init", "--tier", "solo"}, &bytes.Buffer{}, &bytes.Buffer{}) != 2 {
			t.Fatal("accepted unsafe default")
		}
	}
	for _, useHome := range []bool{false, true} {
		t.Setenv("XDG_STATE_HOME", filepath.Join(base, "valid-xdg"))
		t.Setenv("HOME", filepath.Join(base, "valid-home"))
		if useHome {
			t.Setenv("XDG_STATE_HOME", "")
		}
		for range 2 {
			if Run([]string{"init", "--tier", "solo"}, &bytes.Buffer{}, &bytes.Buffer{}) != 0 {
				t.Fatal("valid default or retry failed")
			}
		}
	}
}

func TestExplicitEmptyInitialOptions(t *testing.T) {
	for _, options := range [][]string{{"--iac="}, {"--iac", ""}, {"--overlay-cidr="}, {"--overlay-cidr", ""}, {"--iac=", "--overlay-cidr="}, {"--iac", "", "--overlay-cidr", ""}} {
		dir := filepath.Join(physicalTempDir(t), "state")
		args := append([]string{"--state-dir", dir, "--non-interactive", "init", "--tier", "solo"}, options...)
		args = append(args, "--json")
		var out, diag bytes.Buffer
		if Run(args, &out, &diag) != 2 || out.Len() != 0 || !json.Valid(diag.Bytes()) {
			t.Fatal("explicit empty option not rejected")
		}
		if _, err := os.Lstat(dir); !os.IsNotExist(err) {
			t.Fatal("empty option created state")
		}
		for range 2 {
			if Run([]string{"--state-dir", dir, "init", "--tier", "solo"}, &out, &diag) != 0 {
				t.Fatal("omitted defaults or idempotence failed")
			}
		}
	}
}

// A raw base may be the filesystem root; only the final Store root forbids it.
// Keep this check pure so it never initializes paths below the real root.
func TestFilesystemRootDefaultBase(t *testing.T) {
	base := string(filepath.Separator)
	if !canonicalDefaultBase(base) {
		t.Fatal("filesystem root is a canonical absolute base")
	}
	for _, components := range [][]string{{"latchlane"}, {".local", "state", "latchlane"}} {
		child := filepath.Join(append([]string{base}, components...)...)
		if !canonicalDefaultBase(child) || child == base || filepath.Base(child) != "latchlane" {
			t.Fatal("default base must derive a canonical application child")
		}
	}
}

func TestEmptyTierDoesNotChangeState(t *testing.T) {
	for _, existing := range []string{"", "family", "solo"} {
		for _, empty := range [][]string{{"--tier="}, {"--tier", ""}, {"--iac="}, {"--iac", ""}, {"--overlay-cidr="}, {"--overlay-cidr", ""}} {
			dir := filepath.Join(physicalTempDir(t), "state")
			run := func(args ...string) int {
				return Run(append([]string{"--state-dir", dir, "--non-interactive"}, args...), &bytes.Buffer{}, &bytes.Buffer{})
			}
			var before []byte
			if existing != "" {
				if run("init", "--tier", existing) != 0 {
					t.Fatal("fixture initialization failed")
				}
				var err error
				before, err = os.ReadFile(filepath.Join(dir, "state.json"))
				if err != nil {
					t.Fatal("fixture read failed")
				}
			}
			args := append([]string{"init"}, empty...)
			if run(args...) != 2 {
				t.Fatal("explicit empty tier accepted")
			}
			if existing == "" {
				if _, err := os.Lstat(dir); !os.IsNotExist(err) {
					t.Fatal("empty tier created state")
				}
				continue
			}
			if run("init") != 0 {
				t.Fatal("absent tier did not retain recorded state")
			}
			after, err := os.ReadFile(filepath.Join(dir, "state.json"))
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("empty or absent tier changed state")
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 2 {
				t.Fatal("empty tier created artifacts")
			}
		}
	}
}
