package state

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestActiveFilelessGitWorktree(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(base, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE", "GIT_CONFIG", "GIT_CONFIG_COUNT"} {
		t.Setenv(name, "")
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}
	metadata := filepath.Join(base, "metadata")
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		if err := cmd.Run(); err != nil {
			t.Fatalf("external metadata setup failed: %v", err)
		}
	}
	git("init", "--bare", metadata)
	git("--git-dir="+metadata, "config", "core.bare", "false")
	physical := filepath.Join(base, "physical")
	if err := os.MkdirAll(filepath.Join(physical, "target"), 0700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(base, "alias")
	if err := os.Symlink(filepath.Join(physical, "target"), alias); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_DIR", metadata)
	relative, err := filepath.Rel(mustWorkingDirectory(t), physical)
	if err != nil {
		t.Fatal(err)
	}
	for _, declaration := range []string{physical, alias + "/..", relative} {
		t.Setenv("GIT_WORK_TREE", declaration)
		for _, path := range []string{physical, filepath.Join(physical, "protected", "state")} {
			store, err := Open(path)
			if err == nil {
				store.Close()
				t.Fatal("accepted active worktree state")
			}
			if _, ok := err.(PathError); !ok {
				t.Fatal("expected sanitized path error")
			}
		}
		if _, err := os.Lstat(filepath.Join(physical, "protected")); !os.IsNotExist(err) {
			t.Fatal("created worktree descendants")
		}
		store, err := Open(filepath.Join(base, "outside"))
		if err != nil {
			t.Fatal("rejected unrelated state")
		}
		store.Close()
	}
	if err := os.Unsetenv("GIT_WORK_TREE"); err != nil {
		t.Fatal(err)
	}
	git("--git-dir="+metadata, "config", "core.worktree", physical)
	if store, err := Open(filepath.Join(physical, "protected")); err == nil {
		store.Close()
		t.Fatal("accepted metadata-configured worktree")
	}
	// Ordinary marker checks must work without an installed Git executable.
	if err := os.Unsetenv("GIT_DIR"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", base)
	store, err := Open(filepath.Join(base, "ordinary"))
	if err != nil {
		t.Fatal(err)
	}
	store.Close()
	checkout := filepath.Join(base, "checkout")
	if err := os.Mkdir(checkout, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(checkout, ".git"), []byte("NONSECRET marker"), 0600); err != nil {
		t.Fatal(err)
	}
	if store, err := Open(filepath.Join(checkout, "state")); err == nil {
		store.Close()
		t.Fatal("marker checks required a Git executable")
	}
	// Explicit physical declarations remain usable without Git, including /..
	// after a symlink, while metadata-only contexts still fail closed.
	t.Setenv("GIT_WORK_TREE", alias+"/..")
	if store, err := Open(filepath.Join(physical, "protected")); err == nil {
		store.Close()
		t.Fatal("explicit worktree required a Git executable")
	}
	store, err = Open(filepath.Join(base, "ordinary"))
	if err != nil {
		t.Fatal("explicit worktree blocked unrelated state without Git")
	}
	store.Close()
	if err := os.Unsetenv("GIT_WORK_TREE"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"GIT_DIR", "GIT_COMMON_DIR"} {
		t.Setenv(name, metadata)
		store, err := Open(filepath.Join(base, "unverified"))
		if err == nil {
			store.Close()
			t.Fatal("accepted unverifiable explicit Git context")
		}
		if _, ok := err.(PathError); !ok {
			t.Fatal("expected sanitized verification error")
		}
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Lstat(filepath.Join(base, "unverified")); !os.IsNotExist(err) {
		t.Fatal("unverifiable context created state")
	}
}

func mustWorkingDirectory(t *testing.T) string {
	t.Helper()
	path, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func assertNativeGitWorktree(t *testing.T, worktree string) {
	t.Helper()
	raw, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		t.Fatal("native Git did not discover the worktree")
	}
	actual, err := os.Stat(string(bytes.TrimSuffix(raw, []byte("\n"))))
	expected, expectedErr := os.Stat(worktree)
	if err != nil || expectedErr != nil || !os.SameFile(actual, expected) {
		t.Fatal("native Git selected a different physical worktree")
	}
}

func TestCurrentMetadataGitWorktree(t *testing.T) {
	for _, name := range []string{"GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE", "GIT_CONFIG", "GIT_CONFIG_COUNT"} {
		t.Setenv(name, "")
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(base, 0700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(base)
	metadata := filepath.Join(base, "metadata")
	git := func(args ...string) {
		t.Helper()
		if err := exec.Command("git", args...).Run(); err != nil {
			t.Fatalf("external metadata setup failed: %v", err)
		}
	}
	git("init", "--bare", metadata)
	if err := os.Chmod(metadata, 0700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(metadata)
	bare, err := exec.Command("git", "rev-parse", "--is-bare-repository").Output()
	if err != nil || string(bare) != "true\n" {
		t.Fatal("native Git did not confirm bare metadata")
	}
	// True bare metadata has no checkout boundary.
	store, err := Open(filepath.Join(metadata, "local-state"))
	if err != nil {
		t.Fatal("rejected state in true bare metadata")
	}
	store.Close()
	physical := filepath.Join(base, "physical")
	if err := os.MkdirAll(filepath.Join(physical, "target"), 0700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(base, "alias")
	if err := os.Symlink(filepath.Join(physical, "target"), alias); err != nil {
		t.Fatal(err)
	}
	git("config", "core.bare", "false")
	git("config", "core.worktree", alias+"/..")
	assertNativeGitWorktree(t, physical)
	for _, path := range []string{physical, filepath.Join(physical, "protected", "state")} {
		store, err := Open(path)
		if err == nil {
			store.Close()
			t.Fatal("accepted current-metadata worktree state")
		}
		if _, ok := err.(PathError); !ok {
			t.Fatal("expected sanitized Git boundary refusal")
		}
	}
	if _, err := os.Lstat(filepath.Join(physical, "protected")); !os.IsNotExist(err) {
		t.Fatal("refusal created worktree descendants")
	}
	store, err = Open(filepath.Join(base, "outside"))
	if err != nil {
		t.Fatal("rejected unrelated state")
	}
	if err := store.Write("exports/control.png", []byte("NONSECRET control"), true); err != nil {
		store.Close()
		t.Fatal("rejected unrelated export")
	}
	store.Close()
	// With Git available, an ordinary non-Git CWD still permits state.
	t.Chdir(base)
	store, err = Open(filepath.Join(base, "ordinary"))
	if err != nil {
		t.Fatal("rejected ordinary non-Git state")
	}
	store.Close()
}

// The state root can be outside Git while a managed export ancestor is the
// marker-free active worktree. Reads of state and writes outside it remain safe.
func TestActiveFilelessGitArtifacts(t *testing.T) {
	for _, context := range []string{"explicit", "relative", "physical-alias", "core.worktree", "cwd-metadata"} {
		for _, artifact := range []string{"exports/profile.png", "custom/deep/profile.png", "rendered/wg0.conf", "rendered/peers/phone.conf", "iac/inputs.tfvars.json"} {
			t.Run(context+"/"+artifact, func(t *testing.T) {
				for _, name := range []string{"GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE", "GIT_CONFIG", "GIT_CONFIG_COUNT"} {
					t.Setenv(name, "")
					if err := os.Unsetenv(name); err != nil {
						t.Fatal(err)
					}
				}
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
				payload := []byte("NONSECRET preserved fixture")
				for _, name := range []string{"state.json", artifact} {
					if err := store.Write(name, payload, false); err != nil {
						store.Close()
						t.Fatal(err)
					}
				}
				store.Close()
				worktree := filepath.Join(path, filepath.Dir(artifact))
				metadata := filepath.Join(base, "metadata")
				git := func(args ...string) {
					t.Helper()
					if err := exec.Command("git", args...).Run(); err != nil {
						t.Fatalf("external metadata setup failed: %v", err)
					}
				}
				git("init", "--bare", metadata)
				git("--git-dir="+metadata, "config", "core.bare", "false")
				t.Setenv("GIT_DIR", metadata)
				declaration := worktree
				switch context {
				case "relative":
					declaration, err = filepath.Rel(mustWorkingDirectory(t), worktree)
					if err != nil {
						t.Fatal(err)
					}
				case "physical-alias":
					if err := os.Mkdir(filepath.Join(worktree, "target"), 0700); err != nil {
						t.Fatal(err)
					}
					alias := filepath.Join(base, "alias")
					if err := os.Symlink(filepath.Join(worktree, "target"), alias); err != nil {
						t.Fatal(err)
					}
					declaration = alias + "/.."
				case "core.worktree", "cwd-metadata":
					git("--git-dir="+metadata, "config", "core.worktree", worktree)
				}
				if context == "cwd-metadata" {
					if err := os.Unsetenv("GIT_DIR"); err != nil {
						t.Fatal(err)
					}
					t.Chdir(metadata)
					assertNativeGitWorktree(t, worktree)
				} else if context != "core.worktree" {
					t.Setenv("GIT_WORK_TREE", declaration)
				}
				before, err := os.Stat(filepath.Join(path, artifact))
				if err != nil {
					t.Fatal(err)
				}
				store, err = Open(path)
				if err != nil {
					t.Fatal("unrelated state root rejected")
				}
				defer store.Close()
				assertRefused := func(err error) {
					t.Helper()
					if _, ok := err.(PathError); !ok {
						t.Fatal("expected sanitized Git boundary refusal")
					}
				}
				assertRefused(store.Write(artifact, []byte("NONSECRET replacement"), false))
				assertRefused(store.Write(artifact, payload, true))
				assertRefused(store.Remove(artifact))
				for _, name := range []string{"new.png", "new/deep/profile.png"} {
					assertRefused(store.Write(filepath.Join(filepath.Dir(artifact), name), payload, true))
					if _, err := os.Lstat(filepath.Join(worktree, name)); !os.IsNotExist(err) {
						t.Fatal("refusal published an artifact")
					}
				}
				if _, err := os.Lstat(filepath.Join(worktree, "new")); !os.IsNotExist(err) {
					t.Fatal("refusal created descendants")
				}
				for _, name := range []string{"state.json", artifact} {
					raw, err := os.ReadFile(filepath.Join(path, name))
					if err != nil || !bytes.Equal(raw, payload) {
						t.Fatal("refusal changed existing bytes")
					}
				}
				after, err := os.Stat(filepath.Join(path, artifact))
				if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() {
					t.Fatal("refusal changed existing artifact identity or mode")
				}
				if err := store.Write("outside/control.png", payload, true); err != nil {
					t.Fatal("rejected unrelated export")
				}
				if err := store.Remove("outside/control.png"); err != nil {
					t.Fatal("rejected unrelated removal")
				}
			})
		}
	}
}
