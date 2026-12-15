package state

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

type Store struct {
	root     *os.Root
	lock     *os.File
	worktree fs.FileInfo
	Path     string
}

func safe(info fs.FileInfo, dir bool) bool {
	expected := fs.FileMode(0600)
	if dir {
		expected = 0700
	}
	if info.IsDir() != dir || (!dir && !info.Mode().IsRegular()) || info.Mode().Perm() != expected ||
		info.Mode()&(fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != 0 {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid()) && (dir || stat.Nlink == 1)
}

type PathError string

func (e PathError) Error() string { return string(e) }

const ErrInvalidState = PathError("Invalid state. Preserve it for recovery.")

// Walk with metadata handles: traversing an ancestor must not require listing
// it. All native operations are relative to verified, no-follow descriptors.
func openStateRoot(path string, worktree fs.FileInfo) (*os.Root, error) {
	fd, err := unix.Open("/", directoryHandleFlags, 0)
	if err != nil {
		return nil, err
	}
	current := os.NewFile(uintptr(fd), "/")
	defer func() { _ = current.Close() }()
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for index, part := range parts {
		if err := outsideGitFD(current, worktree); err != nil {
			return nil, err
		}
		parentInfo, err := current.Stat()
		if err != nil {
			return nil, err
		}
		if parentInfo.Mode().Perm()&0022 != 0 && parentInfo.Mode()&fs.ModeSticky == 0 {
			return nil, PathError("State directory cannot traverse a shared writable directory without the sticky bit.")
		}
		if err := checkFileACL(current, false); err != nil {
			return nil, err
		}
		created, raced := false, false
		childFD, err := unix.Openat(int(current.Fd()), part, directoryHandleFlags, 0)
		var next *os.File
		if errors.Is(err, fs.ErrNotExist) {
			next, created, err = stageDirectory(current, part)
			raced = !created
		}
		if err != nil {
			return nil, err
		}
		if next == nil {
			next = os.NewFile(uintptr(childFD), part)
		}
		err = func() error {
			info, err := next.Stat()
			if err != nil {
				return err
			}
			stat, ok := info.Sys().(*syscall.Stat_t)
			if !info.IsDir() || !ok || (stat.Uid != 0 && stat.Uid != uint32(os.Geteuid())) {
				return PathError("State directory must use real directories owned by root or the current user.")
			}
			// Verify the canonical entry against the opened handle. A losing creator
			// must validate the winner without normalizing its permissions.
			var entry unix.Stat_t
			if err := unix.Fstatat(int(current.Fd()), part, &entry, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				return err
			}
			if uint64(entry.Dev) != uint64(stat.Dev) || entry.Ino != stat.Ino || entry.Mode&unix.S_IFMT != unix.S_IFDIR {
				return errACL
			}
			private := created || raced || index == len(parts)-1
			if err := checkFileACL(next, private); err != nil {
				return err
			}
			if private && !safe(info, true) {
				return PathError("State directory must be owner-only (0700).")
			}
			// Confirm entries left by interrupted publication too; a writable, unreadable
			// parent cannot bypass this check just because its child already exists.
			return syncAncestor(current, parentInfo, created)
		}()
		if err != nil {
			_ = next.Close()
			return nil, err
		}
		_ = current.Close()
		current = next
	}
	if err := outsideGitFD(current, worktree); err != nil {
		return nil, err
	}
	// Open the final private directory for os.Root operations, then verify that
	// opened handle against the anchored walk. No secret is accessed through a
	// pathname check followed by an unchecked reopen.
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	expected, expectedErr := current.Stat()
	actual, actualErr := root.Stat(".")
	if expectedErr != nil || actualErr != nil || !os.SameFile(expected, actual) || !safe(actual, true) {
		_ = root.Close()
		return nil, errACL
	}
	if err := checkDirACL(root, true); err != nil {
		_ = root.Close()
		return nil, err
	}
	return root, nil
}

// Marker-free worktrees are visible only in the active invocation's context.
// Compare directory identities during the anchored walk, not cleaned prefixes:
// a relative or symlink/.. declaration follows physical filesystem semantics.
func activeGitWorktree() (fs.FileInfo, error) {
	path := os.Getenv("GIT_WORK_TREE")
	if path == "" {
		raw, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
		if err != nil {
			// Native Git can discover a worktree from the current metadata
			// directory alone. Without an explicit context it is optional:
			// ordinary marker checks need neither Git nor a repository.
			if os.Getenv("GIT_DIR") == "" && os.Getenv("GIT_COMMON_DIR") == "" {
				return nil, nil
			}
			bare, bareErr := exec.Command("git", "rev-parse", "--is-bare-repository").Output()
			if bareErr == nil && string(bare) == "true\n" {
				return nil, nil
			}
			return nil, PathError("Cannot verify the active Git worktree.")
		}
		path = strings.TrimSuffix(string(raw), "\n")
	}
	info, err := os.Stat(path)
	if err != nil || !info.IsDir() {
		return nil, PathError("Cannot verify the active Git worktree.")
	}
	return info, nil
}

// Both root and artifact walks enforce the same marker and physical boundary
// on anchored handles before creating descendants or publishing private bytes.
func outsideGitFD(dir *os.File, worktree fs.FileInfo) error {
	var info unix.Stat_t
	if err := unix.Fstatat(int(dir.Fd()), ".git", &info, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		return PathError("State directory must be outside Git checkouts.")
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if worktree != nil {
		actual, err := dir.Stat()
		if err != nil {
			return err
		}
		if os.SameFile(actual, worktree) {
			return PathError("State directory must be outside Git checkouts.")
		}
	}
	return nil
}

func openDirectoryRead(dir *os.File) (*os.File, error) {
	fd, err := unix.Openat(int(dir.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "."), nil
}

func Open(path string) (*Store, error) {
	if !utf8.ValidString(path) {
		return nil, PathError("State directory must use valid UTF-8.")
	}
	for _, part := range strings.Split(path, string(filepath.Separator)) {
		if ReservedName(part) == ".git" {
			return nil, PathError("State directory must be outside Git checkouts.")
		}
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) == "/" {
		return nil, PathError("State directory must be an absolute path below the filesystem root.")
	}
	if filepath.Clean(path) != path {
		return nil, PathError("State directory must use a canonical absolute path.")
	}
	worktree, err := activeGitWorktree()
	if err != nil {
		return nil, err
	}
	root, err := openStateRoot(path, worktree)
	if err != nil {
		return nil, classifyPath(err)
	}
	parent, err := root.OpenFile(".", directoryHandleFlags, 0)
	if err != nil {
		_ = root.Close()
		return nil, err
	}
	defer func() { _ = parent.Close() }()
	lock, err := openStateLock(root, parent)
	if err != nil {
		_ = root.Close()
		return nil, classifyPath(err)
	}
	s := &Store{root: root, lock: lock, worktree: worktree, Path: path}
	li, err := lock.Stat()
	if err != nil || !safe(li, false) {
		s.Close()
		return nil, PathError("State lock must be an owner-only regular file (0600).")
	}
	if err := checkFileACL(lock, true); err != nil {
		s.Close()
		return nil, err
	}
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX); err != nil {
		s.Close()
		return nil, err
	}
	// A locked open is the recovery boundary for every state read or retry.
	// In particular, a previous rename may have succeeded before its fsync failed.
	if err := syncDir(root); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() { _ = s.lock.Close(); _ = s.root.Close() }

// CheckInitializationRoot refuses adoption of existing artifacts. Call only
// after Load reports absent state, while the Store lock is held. Interrupted
// publication stages are non-authoritative and must remain untouched.
func (s *Store) CheckInitializationRoot() error {
	dir, err := s.parent("state.json", false)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	file, err := dir.OpenFile(".", os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	entries, err := file.ReadDir(-1)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() != ".lock" && !strings.HasPrefix(entry.Name(), ".latchlane-") {
			return PathError("Initialization requires dedicated storage. Select a new dedicated state directory.")
		}
	}
	return nil
}

func (s *Store) parent(name string, create bool) (*os.Root, error) {
	if !filepath.IsLocal(name) || filepath.Clean(name) != name || name == "." {
		return nil, PathError("Invalid artifact path.")
	}
	for _, part := range strings.Split(name, string(filepath.Separator)) {
		if ReservedName(part) == ".git" {
			return nil, PathError("Invalid artifact path.")
		}
	}
	current, err := s.root.OpenRoot(".")
	if err != nil {
		return nil, err
	}
	if err := checkDirACL(current, true); err != nil {
		_ = current.Close()
		return nil, err
	}
	if err := outsideGit(current, s.worktree); err != nil {
		_ = current.Close()
		return nil, err
	}
	dir := filepath.Dir(name)
	if dir == "." {
		return current, nil
	}
	for _, part := range strings.Split(dir, string(filepath.Separator)) {
		if create {
			parent, openErr := current.OpenFile(".", directoryHandleFlags, 0)
			if openErr != nil {
				_ = current.Close()
				return nil, openErr
			}
			child, _, createErr := stageDirectory(parent, part)
			if child != nil {
				_ = child.Close()
			}
			_ = parent.Close()
			if createErr != nil {
				_ = current.Close()
				return nil, classifyPath(createErr)
			}
		}
		info, err := current.Lstat(part)
		if err != nil {
			_ = current.Close()
			return nil, err
		}
		if !safe(info, true) {
			_ = current.Close()
			return nil, PathError("Artifact directories must be owner-only (0700).")
		}
		// Staged children are already normalized and synced before publication.
		// A fallible parent sync can only leave a private, retryable directory.
		// Existing children still require entry durability before any writes.
		if create {
			if err := syncDir(current); err != nil {
				_ = current.Close()
				return nil, err
			}
		}
		next, err := current.OpenRoot(part)
		_ = current.Close()
		if err != nil {
			return nil, classifyPath(err)
		}
		actual, err := next.Stat(".")
		if err != nil || !os.SameFile(info, actual) {
			_ = next.Close()
			return nil, PathError("Artifact directory changed during open.")
		}
		if err := checkDirACL(next, true); err != nil {
			_ = next.Close()
			return nil, err
		}
		current = next
		if err := outsideGit(current, s.worktree); err != nil {
			_ = current.Close()
			return nil, err
		}
	}
	return current, nil
}

func outsideGit(dir *os.Root, worktree fs.FileInfo) error {
	file, err := dir.OpenFile(".", directoryHandleFlags, 0)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	return outsideGitFD(file, worktree)
}

func inspect(dir *os.Root, name string) error {
	info, err := dir.Lstat(name)
	if err != nil {
		return err
	}
	if !safe(info, false) {
		return PathError("State artifacts must be owner-only regular files (0600).")
	}
	file, err := dir.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	actual, err := file.Stat()
	if err != nil || !safe(actual, false) || !os.SameFile(info, actual) {
		return errACL
	}
	return checkFileACL(file, true)
}

func (s *Store) Load() (*State, error) {
	if err := inspect(s.root, "state.json"); err != nil {
		return nil, err
	}
	file, err := s.root.OpenFile("state.json", os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !safe(info, false) {
		return nil, PathError("State must be an owner-only regular file (0600).")
	}
	if err := checkFileACL(file, true); err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(file, 1<<20))
	if err != nil {
		return nil, err
	}
	var record State
	if len(raw) == 1<<20 || jsonv2.Unmarshal(raw, &record, jsonv2.RejectUnknownMembers(true)) != nil || !record.valid() {
		return nil, ErrInvalidState
	}
	return &record, nil
}

func (s *Store) Save(record *State) error {
	if !record.valid() {
		return errors.New("refusing inconsistent state")
	}
	raw, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	return s.Write("state.json", append(raw, '\n'), false)
}

func (s *Store) Write(name string, raw []byte, exclusive bool) error {
	dir, err := s.parent(name, true)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	name = filepath.Base(name)
	if err := inspect(dir, name); !errors.Is(err, fs.ErrNotExist) {
		if err != nil {
			return err
		}
		if exclusive {
			return existingExclusive(dir, name)
		}
	}
	temp := ".latchlane-" + hex.EncodeToString(randomSuffix())
	file, err := dir.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Remove(temp) }()
	err = normalizeNewFile(dir, temp, file)
	if err == nil {
		_, err = file.Write(raw)
	}
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err = errors.Join(err, closeErr); err != nil {
		return err
	}
	if exclusive {
		var parent *os.File
		parent, err = dir.OpenFile(".", directoryHandleFlags, 0)
		if err == nil {
			err = renameExclusive(int(parent.Fd()), temp, name)
			_ = parent.Close()
		}
	} else {
		err = dir.Rename(temp, name)
	}
	if errors.Is(err, fs.ErrExist) && exclusive {
		return existingExclusive(dir, name)
	}
	if err != nil {
		return err
	}
	if err := syncDir(dir); err != nil {
		if exclusive {
			return errors.Join(ErrPublicationPending, err)
		}
		return err
	}
	return nil
}

// An existing exclusive output is never proof of the requested contents.
func existingExclusive(dir *os.Root, name string) error {
	if err := inspect(dir, name); err != nil {
		return err
	}
	if err := syncDir(dir); err != nil {
		return errors.Join(ErrPublicationPending, err)
	}
	return fs.ErrExist
}

var ErrPublicationPending = errors.New("exclusive output retained; directory durability is pending")

func randomSuffix() []byte {
	suffix := make([]byte, 16)
	_, _ = rand.Read(suffix)
	return suffix
}

func syncDir(dir *os.Root) error {
	file, err := dir.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	return file.Sync()
}

func (s *Store) Remove(name string) error {
	dir, err := s.parent(name, false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	name = filepath.Base(name)
	if err := inspect(dir, name); errors.Is(err, fs.ErrNotExist) {
		return syncDir(dir)
	} else if err != nil {
		return err
	}
	if err := dir.Remove(name); err != nil {
		return err
	}
	return syncDir(dir)
}

// Only a successful mkdir grants permission to normalize inherited mode bits.
func normalizeNewDirFile(file *os.File, expected fs.FileInfo) error {
	info, err := file.Stat()
	if err != nil || !os.SameFile(expected, info) || !info.IsDir() {
		return errACL
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) {
		return errACL
	}
	if err := checkFileACL(file, true); err != nil {
		return err
	}
	if err := chmodDirectoryHandle(file); err != nil {
		return err
	}
	info, err = file.Stat()
	if err != nil || !safe(info, true) {
		return errACL
	}
	return nil
}

func syncAncestor(dir *os.File, info fs.FileInfo, created bool) error {
	file, err := openDirectoryRead(dir)
	if err == nil {
		err = file.Sync()
		_ = file.Close()
	}
	if !created && errors.Is(err, fs.ErrPermission) && !couldWrite(info) {
		return nil
	}
	return err
}

// Treat ACL-masked group writes, root and unknown metadata conservatively.
// Darwin's ACL trust check has already excluded positive write grants here.
func couldWrite(info fs.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || os.Geteuid() == 0 {
		return true
	}
	if stat.Uid == uint32(os.Geteuid()) {
		return info.Mode().Perm()&0200 != 0
	}
	// Group mode is also the POSIX ACL mask on Linux. Without resolving
	// named ACL subjects, any group/other write bit is potentially effective.
	return info.Mode().Perm()&0022 != 0
}

// Only these native errors establish an invalid path shape. Permission and I/O
// failures retain the operational classification.
func classifyPath(err error) error {
	if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
		return PathError("State path and lock must use real directories and a regular file; symlinks are not allowed.")
	}
	return err
}

func removeNewDir(parent *os.File, name string, child *os.File) {
	info, err := child.Stat()
	var entry unix.Stat_t
	if err != nil || unix.Fstatat(int(parent.Fd()), name, &entry, unix.AT_SYMLINK_NOFOLLOW) != nil {
		return
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if ok && uint64(entry.Dev) == uint64(stat.Dev) && entry.Ino == stat.Ino && entry.Mode&unix.S_IFMT == unix.S_IFDIR {
		_ = unix.Unlinkat(int(parent.Fd()), name, unix.AT_REMOVEDIR)
	}
}

func sameNewFile(dir *os.Root, name string, file *os.File) bool {
	info, err := file.Stat()
	entry, entryErr := dir.Lstat(name)
	if err != nil || entryErr != nil || !os.SameFile(info, entry) || !info.Mode().IsRegular() {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid()) && stat.Nlink == 1
}

func normalizeNewFile(dir *os.Root, name string, file *os.File) error {
	if !sameNewFile(dir, name, file) {
		return errACL
	}
	if err := checkFileACL(file, true); err != nil {
		return err
	}
	if err := file.Chmod(0600); err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil || !safe(info, false) {
		return errACL
	}
	return nil
}

func removeNewFile(dir *os.Root, name string, file *os.File) {
	if sameNewFile(dir, name, file) {
		_ = dir.Remove(name)
	}
}
