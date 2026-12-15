package state

import (
	"errors"
	"golang.org/x/sys/unix"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

func TestExclusiveSyncProbe(t *testing.T) {
	path := os.Getenv("LATCHLANE_EXCLUSIVE_SYNC_PROBE")
	if path == "" {
		return
	}
	// Keep fault-injection ordinal counts on one thread; no production hook.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	root, err := os.OpenRoot(path)
	if err != nil {
		os.Exit(10)
	}
	defer func() { _ = root.Close() }()
	store := &Store{root: root}
	err = store.Write("nested/output.png", []byte("NONSECRET replacement"), true)
	if os.Getenv("LATCHLANE_EXCLUSIVE_EXPECT") == "pending" {
		if !errors.Is(err, ErrPublicationPending) || errors.Is(err, fs.ErrExist) {
			os.Exit(11)
		}
	} else if !errors.Is(err, fs.ErrExist) {
		os.Exit(12)
	}
}

func TestExclusivePublicationSyncRetry(t *testing.T) {
	strace, err := exec.LookPath("strace")
	if err != nil {
		t.Skip("strace required for actual directory-sync EIO")
	}
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(base, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(base, "nested"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, probe := range []struct{ inject, expect string }{{"fsync:error=EIO:when=3", "pending"}, {"fsync:error=EIO:when=2", "pending"}, {"", "existing"}} {
		args := []string{os.Args[0], "-test.run=^TestExclusiveSyncProbe$"}
		if probe.inject != "" {
			args = append([]string{strace, "-f", "-qq", "-e", "trace=fsync", "-e", "inject=" + probe.inject}, args...)
		}
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Env = append(os.Environ(), "LATCHLANE_EXCLUSIVE_SYNC_PROBE="+base, "LATCHLANE_EXCLUSIVE_EXPECT="+probe.expect)
		if _, err := cmd.CombinedOutput(); err != nil {
			t.Fatal("exclusive output durability classification failed", probe.expect)
		}
		file := filepath.Join(base, "nested", "output.png")
		info, err := os.Stat(file)
		if err != nil || !safe(info, false) {
			t.Fatal("published output was not retained privately")
		}
		raw, err := os.ReadFile(file)
		if err != nil || string(raw) != "NONSECRET replacement" {
			t.Fatal("existing bytes changed during retry")
		}
	}
}

func TestExclusiveRenameLinuxErrnoPolicy(t *testing.T) {
	// Linux's errno with Darwin ENOTSUP's numeric value is operational here.
	if exclusiveRenameError(unix.EL2NSYNC) != unix.EL2NSYNC {
		t.Fatal("Darwin errno classification leaked into Linux policy")
	}
}
