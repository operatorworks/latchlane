package state

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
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

func TestNewInheritedDirectoryModes(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(base, 0700|fs.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	store, err := Open(filepath.Join(base, "new"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	info, err := os.Stat(store.Path)
	if err != nil || !safe(info, true) {
		t.Fatal("new inherited-mode directory not normalized")
	}
	// Existing private and artifact directories must never be normalized.
	for _, path := range []string{filepath.Join(base, "existing"), filepath.Join(store.Path, "existing")} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0700|fs.ModeSetgid); err != nil {
			t.Fatal(err)
		}
	}
	if existing, err := Open(filepath.Join(base, "existing")); err == nil {
		existing.Close()
		t.Fatal("accepted existing setgid state")
	}
	if err := store.Write("existing/output", []byte("NONSECRET"), true); err == nil {
		t.Fatal("accepted existing setgid artifact dir")
	}
	for _, path := range []string{filepath.Join(base, "existing"), filepath.Join(store.Path, "existing")} {
		info, err := os.Stat(path)
		if err != nil || info.Mode()&fs.ModeSetgid == 0 {
			t.Fatal("modified existing directory")
		}
		entries, err := os.ReadDir(path)
		if err != nil || len(entries) != 0 {
			t.Fatal("published before permission validation")
		}
	}
}

func TestAncestorSyncPermissions(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires ordinary user permissions")
	}
	for _, mode := range []fs.FileMode{0100, 0111, 0300} {
		t.Run(fmt.Sprintf("%o", mode), func(t *testing.T) {
			base, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(base, 0700); err != nil {
				t.Fatal(err)
			}
			ancestor := filepath.Join(base, "ancestor")
			root := filepath.Join(ancestor, "state")
			if err := os.Mkdir(ancestor, 0700); err != nil {
				t.Fatal(err)
			}
			if mode == 0100 || mode == 0111 {
				if err := os.Mkdir(root, 0700); err != nil {
					t.Fatal(err)
				}
			}
			defer func() { _ = os.Chmod(ancestor, 0700) }()
			if err := os.Chmod(ancestor, mode); err != nil {
				t.Fatal(err)
			}
			for attempt := 0; attempt < 2; attempt++ {
				store, err := Open(root)
				if mode == 0100 || mode == 0111 {
					if err != nil {
						t.Fatal("traverse-only ancestor required read permission", err)
					}
					if err := store.Write("artifact", []byte("NONSECRET"), false); err != nil {
						store.Close()
						t.Fatal(err)
					}
					store.Close()
				} else {
					if err == nil {
						store.Close()
						t.Fatal("writable unreadable ancestor bypassed durability")
					}
					if _, err := os.Stat(root); err != nil {
						t.Fatal("missing interrupted mkdir remnant")
					}
					if _, err := os.Stat(filepath.Join(root, ".lock")); !os.IsNotExist(err) {
						t.Fatal("published lock before ancestor durability confirmation")
					}
				}
			}
		})
	}
}

func TestOwnerBitUmasks(t *testing.T) {
	if mask := os.Getenv("LATCHLANE_TEST_UMASK"); mask != "" {
		value, err := strconv.ParseInt(mask, 8, 32)
		if err != nil {
			t.Fatal(err)
		}
		unix.Umask(int(value))
		path := os.Getenv("LATCHLANE_TEST_ROOT")
		store, err := Open(filepath.Join(path, "new", "state"))
		if err != nil {
			t.Fatal(err)
		}
		record := &State{Version: 1, Tier: "family", IaC: "terraform", Initialized: time.Now().UTC()}
		if err := store.Save(record); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"iac/inputs.tfvars.json", "rendered/peers/example.conf", "new/qr.png"} {
			if err := store.Write(name, []byte("NONSECRET"), true); err != nil {
				t.Fatal(err)
			}
		}
		store.Close()
		unix.Umask(0077)
		store, err = Open(filepath.Join(path, "new", "state"))
		if err != nil {
			t.Fatal("retry:", err)
		}
		defer store.Close()
		if _, err := store.Load(); err != nil {
			t.Fatal(err)
		}
		if err := store.Write("iac/inputs.tfvars.json", []byte("NONSECRET retry"), false); err != nil {
			t.Fatal(err)
		}
		unsafe := filepath.Join(store.Path, "unsafe")
		if err := os.Mkdir(unsafe, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(unsafe, 0300); err != nil {
			t.Fatal(err)
		}
		if err := store.Write("unsafe/artifact", []byte("NONSECRET"), false); err == nil {
			t.Fatal("normalized existing unsafe directory")
		}
		info, err := os.Stat(unsafe)
		if err != nil || info.Mode().Perm() != 0300 {
			t.Fatal("changed existing unsafe directory")
		}
		if err := os.Chmod(unsafe, 0700); err != nil {
			t.Fatal(err)
		}
		store.Close()
		lock := filepath.Join(store.Path, ".lock")
		if err := os.Chmod(lock, 0400); err != nil {
			t.Fatal(err)
		}
		if retry, err := Open(store.Path); err == nil {
			retry.Close()
			t.Fatal("normalized existing unsafe lock")
		}
		info, err = os.Stat(lock)
		if err != nil || info.Mode().Perm() != 0400 {
			t.Fatal("changed existing unsafe lock")
		}
		return
	}
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(base, 0700); err != nil {
		t.Fatal(err)
	}
	for _, mask := range []string{"0000", "0200", "0400", "0700", "0777"} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestOwnerBitUmasks$")
		cmd.Env = append(os.Environ(), "LATCHLANE_TEST_UMASK="+mask, "LATCHLANE_TEST_ROOT="+filepath.Join(base, mask))
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("umask %s: %v: %s", mask, err, output)
		}
	}
}

func TestExclusivePublication(t *testing.T) {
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
	defer store.Close()
	if err := store.Write("qr.png", []byte("NONSECRET"), true); err != nil {
		t.Fatal(err)
	}
	info, err := store.root.Stat("qr.png")
	if err != nil || info.Sys().(*syscall.Stat_t).Nlink != 1 || !safe(info, false) {
		t.Fatal("publication is not a private one-link file")
	}
	if err := store.Write("qr.png", []byte("replacement"), true); err != fs.ErrExist {
		t.Fatal("exclusive publication overwrote target")
	}
	raw, err := store.root.ReadFile("qr.png")
	if err != nil || string(raw) != "NONSECRET" {
		t.Fatal("existing bytes changed")
	}
	if err := store.Write("candidate", []byte("NONSECRET candidate"), false); err != nil {
		t.Fatal(err)
	}
	parent, err := store.root.OpenFile(".", directoryHandleFlags, 0)
	if err != nil {
		t.Fatal(err)
	}
	err = renameExclusive(int(parent.Fd()), "candidate", "qr.png")
	_ = parent.Close()
	if !errors.Is(err, fs.ErrExist) {
		t.Fatal("native exclusive rename overwrote target")
	}
	candidate, err := store.root.ReadFile("candidate")
	if err != nil || string(candidate) != "NONSECRET candidate" {
		t.Fatal("exclusive refusal consumed source")
	}
	raw, err = store.root.ReadFile("qr.png")
	if err != nil || string(raw) != "NONSECRET" {
		t.Fatal("exclusive refusal changed destination")
	}
	if err := store.root.Remove("candidate"); err != nil {
		t.Fatal(err)
	}
	if err := store.root.Remove("qr.png"); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(store.Path)
	if err != nil || len(entries) != 1 || entries[0].Name() != ".lock" {
		t.Fatal("publication left an extra copy")
	}
}

func TestLockDirectoryRefusedUnmodified(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(base, 0700); err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(base, ".lock")
	if err := os.Mkdir(lock, 0700); err != nil {
		t.Fatal(err)
	}
	before, err := os.Lstat(lock)
	if err != nil {
		t.Fatal(err)
	}
	store, err := Open(base)
	if store != nil {
		store.Close()
	}
	var invalid PathError
	if !errors.As(err, &invalid) {
		t.Fatal("directory lock must be classified as an invalid path")
	}
	after, err := os.Lstat(lock)
	if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() {
		t.Fatal("invalid lock object changed")
	}
}

func TestConcurrentLockCreationKeepsCanonicalInode(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(base, 0700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	parent, err := root.OpenFile(".", directoryHandleFlags, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = parent.Close() }()
	type result struct {
		file *os.File
		err  error
	}
	const contenders = 12
	results := make(chan result, contenders)
	start := make(chan struct{})
	for range contenders {
		go func() { <-start; file, err := openStateLock(root, parent); results <- result{file, err} }()
	}
	close(start)
	var handles []*os.File
	defer func() {
		for _, file := range handles {
			_ = file.Close()
		}
	}()
	for range contenders {
		result := <-results
		if result.err != nil {
			t.Fatal(result.err)
		}
		handles = append(handles, result.file)
	}
	canonical, err := root.Lstat(".lock")
	if err != nil || !safe(canonical, false) {
		t.Fatal("canonical lock is unsafe")
	}
	for _, file := range handles {
		info, err := file.Stat()
		if err != nil || !os.SameFile(canonical, info) {
			t.Fatal("creator returned a stage or replaced lock inode")
		}
	}
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil || len(entries) != 1 || entries[0].Name() != ".lock" {
		t.Fatal("concurrent creators did not discard only their own stages")
	}
}

func TestPathShapeClassificationPreservesOperationalErrors(t *testing.T) {
	for _, err := range []error{unix.EIO, unix.EACCES, unix.EPERM} {
		if classifyPath(err) != err {
			t.Fatal("operational error classified as invalid input")
		}
	}
	for _, err := range []error{unix.ELOOP, unix.ENOTDIR} {
		var path PathError
		if !errors.As(classifyPath(err), &path) {
			t.Fatal("invalid path shape retained operational status")
		}
	}
}

func TestInitializationCheckUsesAnchoredRoot(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(base, 0700) != nil {
		t.Fatal("protect fixture")
	}
	path := filepath.Join(base, "state")
	store, err := Open(path)
	if err != nil {
		t.Fatal("open fixture")
	}
	defer store.Close()
	if err := os.Rename(path, filepath.Join(base, "original")); err != nil {
		t.Fatal("move fixture")
	}
	if os.Mkdir(path, 0700) != nil || os.WriteFile(filepath.Join(path, "unrelated"), []byte("NONSECRET"), 0600) != nil {
		t.Fatal("replace fixture")
	}
	if err := store.CheckInitializationRoot(); err != nil {
		t.Fatal("initialization check followed replacement pathname")
	}
	if err := os.WriteFile(filepath.Join(base, "original", "unrelated"), []byte("NONSECRET"), 0600); err != nil {
		t.Fatal("populate anchored fixture")
	}
	var invalid PathError
	if !errors.As(store.CheckInitializationRoot(), &invalid) {
		t.Fatal("initialization check accepted anchored unrelated entry")
	}
}

func TestInvalidUTF8StatePathCreatesNothing(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil || os.Chmod(base, 0700) != nil {
		t.Fatal("protect fixture")
	}
	path := filepath.Join(base, "new", string([]byte{0xff}), "state")
	store, err := Open(path)
	if store != nil {
		store.Close()
	}
	var invalid PathError
	if !errors.As(err, &invalid) || invalid.Error() != "State directory must use valid UTF-8." {
		t.Fatal("invalid UTF-8 path did not receive a static path error")
	}
	if entries, err := os.ReadDir(base); err != nil || len(entries) != 0 {
		t.Fatal("invalid UTF-8 path created filesystem entries")
	}
}

func TestOutsideGitFDPropagatesProbeFailure(t *testing.T) {
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := dir.Close(); err != nil {
		t.Fatal(err)
	}
	err = outsideGitFD(dir, nil)
	var pathErr PathError
	if !errors.Is(err, unix.EBADF) || errors.As(err, &pathErr) {
		t.Fatal("failed Git marker probe was classified as a checkout")
	}
}

func TestUnsearchableAncestorOperationalFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires ordinary user permissions")
	}
	base, err := os.MkdirTemp("", "latchlane-permission-*")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(base) }()
	base, err = filepath.EvalSymlinks(base)
	if err != nil {
		t.Fatal(err)
	}
	blocked := filepath.Join(base, "blocked")
	if err := os.Mkdir(blocked, 0700); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(blocked, 0700) }()
	if err := os.Chmod(blocked, 0000); err != nil {
		t.Fatal(err)
	}
	store, err := Open(filepath.Join(blocked, "state"))
	if store != nil {
		store.Close()
		t.Fatal("unsearchable ancestor accepted")
	}
	var pathErr PathError
	if !errors.Is(err, fs.ErrPermission) || errors.As(err, &pathErr) {
		t.Fatal("ancestor permission failure was classified as a path policy error")
	}
	if err := os.Chmod(blocked, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(blocked, "state")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("permission failure created state")
	}
}
