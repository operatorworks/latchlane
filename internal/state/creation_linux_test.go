package state

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Subprocess-only umask and fault injection never change the test runner's mask.
func TestCreationProbe(t *testing.T) {
	path := os.Getenv("LATCHLANE_CREATION_PROBE")
	if path == "" {
		return
	}
	if os.Getenv("LATCHLANE_CREATION_MASK") == "restrictive" {
		syscall.Umask(0777)
	}
	store, err := Open(path)
	if err != nil {
		var pathErr PathError
		if errors.As(err, &pathErr) {
			fmt.Fprintln(os.Stderr, pathErr)
		} else {
			fmt.Fprintln(os.Stderr, "operational failure")
		}
		os.Exit(10)
	}
	defer store.Close()
	if os.Getenv("LATCHLANE_CREATION_ARTIFACT") == "1" {
		if err := store.Write("nested/deeper/output.png", []byte("NONSECRET"), true); err != nil {
			os.Exit(11)
		}
	}
}

func TestStagedCreationCrash(t *testing.T) {
	strace, err := exec.LookPath("strace")
	if err != nil {
		t.Skip("strace required for actual SIGKILL fault injection")
	}
	for _, kind := range []string{"root", "intermediate", "artifact", "lock"} {
		for _, mask := range []string{"normal", "restrictive"} {
			t.Run(kind+"/"+mask, func(t *testing.T) {
				base, err := filepath.EvalSymlinks(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(base, 0700); err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(base, "state")
				canonical := path
				if kind == "intermediate" {
					path = filepath.Join(path, "state")
				}
				if kind == "lock" || kind == "artifact" {
					if err := os.Mkdir(path, 0700); err != nil {
						t.Fatal(err)
					}
				}
				if kind == "lock" {
					canonical = filepath.Join(path, ".lock")
				}
				if kind == "artifact" {
					store, err := Open(path)
					if err != nil {
						t.Fatal(err)
					}
					store.Close()
					canonical = filepath.Join(path, "nested")
				}
				env := append(os.Environ(), "LATCHLANE_CREATION_PROBE="+path, "LATCHLANE_CREATION_MASK="+mask)
				if kind == "artifact" {
					env = append(env, "LATCHLANE_CREATION_ARTIFACT=1")
				}
				call := "fchmodat2"
				if kind == "lock" {
					call = "fchmod"
				}
				cmd := exec.Command(strace, "-f", "-qq", "-e", "trace="+call, "-e", "inject="+call+":error=EINTR:signal=SIGKILL:when=1", os.Args[0], "-test.run=^TestCreationProbe$")
				cmd.Env = env
				out, err := cmd.CombinedOutput()
				if err == nil || !strings.Contains(string(out), "SIGKILL") {
					t.Fatal("normalization probe was not killed")
				}
				info, err := os.Lstat(canonical)
				if !errors.Is(err, fs.ErrNotExist) && (err != nil || !safe(info, kind != "lock")) {
					t.Fatal("unsafe canonical entry after SIGKILL")
				}
				retry := exec.Command(os.Args[0], "-test.run=^TestCreationProbe$")
				retry.Env = append(env, "LATCHLANE_CREATION_MASK=normal")
				if out, err := retry.CombinedOutput(); err != nil {
					t.Fatalf("normal retry failed: %v %s", err, out)
				}
			})
		}
	}
}

func TestStagedDirectoryFallbackAndUnsupportedPublication(t *testing.T) {
	strace, err := exec.LookPath("strace")
	if err != nil {
		t.Skip("strace required for syscall fault injection")
	}
	for _, probe := range []struct{ call, errno string }{
		{"fchmodat2", "ENOSYS"},
		{"renameat2", "ENOSYS"},
		{"renameat2", "EINVAL"},
		{"renameat2", "EOPNOTSUPP"},
		{"renameat2", "EACCES"},
		{"renameat2", "EIO"},
	} {
		call := probe.call
		t.Run(call+"/"+probe.errno, func(t *testing.T) {
			base, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(base, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(base, "state")
			cmd := exec.Command(strace, "-f", "-qq", "-e", "trace="+call, "-e", "inject="+call+":error="+probe.errno, os.Args[0], "-test.run=^TestCreationProbe$")
			cmd.Env = append(os.Environ(), "LATCHLANE_CREATION_PROBE="+path, "LATCHLANE_CREATION_MASK=restrictive")
			out, err := cmd.CombinedOutput()
			if call == "fchmodat2" {
				if err != nil {
					t.Fatal("old-kernel chmod fallback failed")
				}
				info, err := os.Stat(path)
				if err != nil || !safe(info, true) {
					t.Fatal("fallback left unsafe directory")
				}
			} else {
				if err == nil {
					t.Fatal("unsupported exclusive rename did not fail closed")
				}
				if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
					t.Fatal("failed rename published canonical entry")
				}
				want := "Choose storage supporting atomic no-replace publication."
				if probe.errno == "EACCES" || probe.errno == "EIO" {
					want = "operational failure"
				}
				if !strings.Contains(string(out), want) {
					t.Fatal("publication failure has wrong diagnostic or classification")
				}
				if entries, err := os.ReadDir(base); err != nil || len(entries) != 0 {
					t.Fatal("failed publication left staging entries")
				}
			}
		})
	}
}

func TestCreationLoserRace(t *testing.T) {
	strace, err := exec.LookPath("strace")
	if err != nil {
		t.Skip("strace required to hold publication during competing creation")
	}
	for _, kind := range []string{"directory", "lock", "artifact"} {
		for _, unsafe := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/unsafe=%v", kind, unsafe), func(t *testing.T) {
				base, err := filepath.EvalSymlinks(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(base, 0700); err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(base, "state")
				parent, canonical, prefix := base, path, ".latchlane-dir-"
				if kind != "directory" {
					store, err := Open(path)
					if err != nil {
						t.Fatal(err)
					}
					store.Close()
					parent = path
					if kind == "lock" {
						canonical, prefix = filepath.Join(path, ".lock"), ".latchlane-lock-"
						if err := os.Remove(canonical); err != nil {
							t.Fatal(err)
						}
					} else {
						canonical = filepath.Join(path, "nested")
					}
				}
				cmd := exec.Command(strace, "-f", "-qq", "-e", "trace=renameat2", "-e", "inject=renameat2:delay_enter=200ms:when=1", os.Args[0], "-test.run=^TestCreationProbe$")
				cmd.Env = append(os.Environ(), "LATCHLANE_CREATION_PROBE="+path, "LATCHLANE_CREATION_MASK=restrictive")
				if kind == "artifact" {
					cmd.Env = append(cmd.Env, "LATCHLANE_CREATION_ARTIFACT=1")
				}
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				defer func() { _ = cmd.Process.Kill() }()
				deadline := time.Now().Add(3 * time.Second)
				for {
					entries, err := os.ReadDir(parent)
					if err != nil {
						t.Fatal(err)
					}
					staged := false
					for _, entry := range entries {
						staged = staged || strings.HasPrefix(entry.Name(), prefix)
					}
					if staged {
						break
					}
					if time.Now().After(deadline) {
						t.Fatal("publication stage never appeared")
					}
					time.Sleep(time.Millisecond)
				}
				mode := fs.FileMode(0700)
				if kind == "lock" {
					mode = 0600
				}
				if unsafe {
					mode &^= 0200
				}
				if kind == "lock" {
					err = os.WriteFile(canonical, nil, mode)
				} else {
					err = os.Mkdir(canonical, mode)
				}
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(canonical, mode); err != nil {
					t.Fatal(err)
				}
				before, err := os.Lstat(canonical)
				if err != nil {
					t.Fatal(err)
				}
				err = cmd.Wait()
				if (err != nil) != unsafe {
					t.Fatal("concurrent winner validation returned wrong outcome")
				}
				after, err := os.Lstat(canonical)
				if err != nil || !os.SameFile(before, after) || after.Mode().Perm() != mode {
					t.Fatal("concurrent winner changed")
				}
				entries, err := os.ReadDir(parent)
				if err != nil {
					t.Fatal(err)
				}
				for _, entry := range entries {
					if strings.HasPrefix(entry.Name(), prefix) {
						t.Fatal("losing creator retained its own stage")
					}
				}
			})
		}
	}
}
