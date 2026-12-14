package state

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIgnoredGitComponents(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal("fixture root unavailable")
	}
	if err := os.Chmod(base, 0700); err != nil {
		t.Fatal("fixture protection failed")
	}
	store, err := Open(filepath.Join(base, "state"))
	if err != nil {
		t.Fatal("state fixture failed")
	}
	defer store.Close()
	for _, ignored := range "\u200c\u200d\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u206a\u206b\u206c\u206d\u206e\u206f\ufeff" {
		alias := ".G" + string(ignored) + "iT"
		for _, path := range []string{alias + "/state", "missing/" + alias + "/state"} {
			if s, err := Open(filepath.Join(base, path)); err == nil {
				s.Close()
				t.Fatal("Git alias accepted as state")
			}
			if err := store.Write(path, []byte("NONSECRET fixture"), true); err == nil {
				t.Fatal("Git alias accepted as artifact")
			}
		}
		for _, path := range []string{filepath.Join(base, alias), filepath.Join(base, "missing"), filepath.Join(store.Path, alias), filepath.Join(store.Path, "missing")} {
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatal("Git alias refusal created a parent")
			}
		}
	}
	// Ignorables and full folding only affect comparisons, not safe spellings.
	name := "safe\u200c/ſafe.png"
	if err := store.Write(name, []byte("NONSECRET fixture"), true); err != nil {
		t.Fatal("safe Unicode rejected")
	}
	if _, err := os.Lstat(filepath.Join(store.Path, name)); err != nil {
		t.Fatal("safe Unicode spelling changed")
	}
}
