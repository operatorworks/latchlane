package state

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestUnsafePaths(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	checkout := filepath.Join(base, "checkout")
	if err := os.Mkdir(checkout, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(checkout, ".git"), []byte("gitdir: synthetic"), 0600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(base, "alias")
	if err := os.Symlink(checkout, alias); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(checkout, "state"), filepath.Join(alias, "state"), "relative"} {
		if s, err := Open(path); err == nil {
			s.Close()
			t.Fatal("accepted unsafe state root")
		}
	}
	path := filepath.Join(base, "state")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	outside := filepath.Join(base, "outside")
	if err := os.WriteFile(outside, []byte("unchanged"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(path, "state.json")); err != nil {
		t.Fatal(err)
	}
	if err := s.Write("state.json", nil, false); err == nil {
		t.Fatal("accepted symlink write")
	}
	if actual, err := os.ReadFile(outside); err != nil || string(actual) != "unchanged" {
		t.Fatal("outside file changed")
	}
	if err := os.WriteFile(filepath.Join(path, "insecure"), nil, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(path, "insecure"), 0644); err != nil {
		t.Fatal(err)
	}
	if s.Write("insecure", nil, false) == nil {
		t.Fatal("accepted insecure file")
	}
	if _, err := os.Stat(filepath.Join(checkout, "state")); !os.IsNotExist(err) {
		t.Fatal("created state inside checkout")
	}
	if err := s.Write("nested/profile.png", nil, true); err != nil {
		t.Fatal(err)
	}
	if err := s.Write("nested/profile.png", nil, true); err != fs.ErrExist {
		t.Fatal("exclusive output allowed overwrite")
	}
}
