package state

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestUnsafePaths(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(base, 0700); err != nil {
		t.Fatalf("protect physical temporary root: %v", err)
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
	for _, path := range []string{filepath.Join(checkout, "state"), filepath.Join(alias, "state"), "relative",
		base + "/./state", base + "/alias/../state", base + "/missing/../state", base + "/alias/./state"} {
		if s, err := Open(path); err == nil {
			s.Close()
			t.Fatal("accepted unsafe state root")
		}
	}
	path := filepath.Join(base, "state")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("unsafe raw path created unintended state")
	}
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

func TestReservedArtifactPaths(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(base, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(base, "state")
	store, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	record := &State{Version: 1, Tier: "family", IaC: "terraform", Initialized: time.Now().UTC()}
	if err := store.Save(record); err != nil {
		store.Close()
		t.Fatal(err)
	}
	for _, name := range []string{".git/phone.png", "nested/.GiT/phone.png", ".GIT"} {
		if err := store.Write(name, nil, true); err == nil {
			t.Fatal("accepted reserved artifact component")
		}
	}
	entries, err := os.ReadDir(path)
	if err != nil || len(entries) != 2 {
		t.Fatal("reserved path created artifact or parent directory")
	}
	if err := store.Write("allowed/phone.png", nil, true); err != nil {
		t.Fatal(err)
	}
	store.Close()
	store, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := store.Load(); err != nil {
		t.Fatal("reserved artifact attempt made state unreadable")
	}
}

func TestStateGitComponentsCreateNothing(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(base, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{".git", ".git/state", "new/.GiT/state", "new/deeper/.GIT"} {
		if store, err := Open(filepath.Join(base, name)); err == nil {
			store.Close()
			t.Fatal("accepted reserved state component")
		} else if _, ok := err.(PathError); !ok {
			t.Fatal("expected safe path error")
		}
		if entries, err := os.ReadDir(base); err != nil || len(entries) != 0 {
			t.Fatal("reserved component created directories")
		}
	}
	store, err := Open(filepath.Join(base, "sibling"))
	if err != nil {
		t.Fatal("reserved path attempts prevented sibling access")
	}
	store.Close()
}

func TestArtifactGitMarkers(t *testing.T) {
	for _, markerDir := range []bool{false, true} {
		t.Run(fmt.Sprint(markerDir), func(t *testing.T) {
			base, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(base, 0700); err != nil {
				t.Fatal(err)
			}
			store, err := Open(filepath.Join(base, "state"))
			if err != nil {
				t.Fatal(err)
			}
			record := &State{Version: 1, Tier: "family", IaC: "terraform", Initialized: time.Now().UTC()}
			if err := store.Save(record); err != nil {
				store.Close()
				t.Fatal(err)
			}
			worktree := filepath.Join(store.Path, "exports", "worktree")
			if err := os.MkdirAll(worktree, 0700); err != nil {
				t.Fatal(err)
			}
			marker := filepath.Join(worktree, ".git")
			if markerDir {
				err = os.Mkdir(marker, 0700)
			} else {
				err = os.WriteFile(marker, []byte("gitdir: synthetic"), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"exports/worktree/phone.png", "exports/worktree/new/deep/phone.png"} {
				if err := store.Write(name, []byte("synthetic"), true); err == nil {
					t.Fatal("accepted artifact in nested Git worktree")
				}
			}
			if entries, err := os.ReadDir(worktree); err != nil || len(entries) != 1 || entries[0].Name() != ".git" {
				t.Fatal("Git rejection created artifact or descendants")
			}
			if err := store.Write("exports/protected/phone.png", []byte("synthetic"), true); err != nil {
				t.Fatal("valid protected export failed")
			}
			store.Close()
			store, err = Open(filepath.Join(base, "state"))
			if err != nil {
				t.Fatal("Git artifact rejection prevented state recovery")
			}
			defer store.Close()
			if _, err := store.Load(); err != nil {
				t.Fatal("Git artifact rejection damaged state")
			}
		})
	}
}
